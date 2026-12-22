package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// rpRawServer is a lightweight HTTP/1.1 reverse-proxy engine for simple plain
// HTTP rules (no TLS, subrules, auth, UA filters, access logging or statistics).
// It bypasses net/http/httputil per-request overhead, keeps backend connections
// synchronous per client connection, and uses Linux splice(2) for large bodies.
type rpRawServer struct {
	m              *reverseproxyManager
	ruleKey        string
	proxy          *rpProxyConfig
	target         *rpTarget
	ln             net.Listener
	pool           chan *rpRawBackendConn
	closed         atomic.Bool
	closeOnce      sync.Once
	dialTimeout    time.Duration
	headerTimeout  time.Duration
	smallBodyLimit int64
	disableStats   bool

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
}

type rpRawBackendConn struct {
	conn net.Conn
	tcp  *net.TCPConn
}

type rpRawHeaderSpan struct {
	name  []byte
	value []byte
	line  []byte
}

type rpRawReqInfo struct {
	method      []byte
	methodHead  bool
	http10      bool
	keepAlive   bool
	clientClose bool
	hasCL       bool
	contentLen  int64
	chunked     bool
	origin      []byte
	userAgent   []byte
	hostVal     []byte
	upgrade     bool
	expect100   bool
	expectOther bool
	path        []byte
}

var (
	errRawHeaderTooLarge = errors.New("header too large")
	errRawBadRequest     = errors.New("bad request")
	slashBytes           = []byte("/")
	crlfBytes            = []byte("\r\n")
	http11Bytes          = []byte("HTTP/1.1")
	http10Bytes          = []byte("HTTP/1.0")
)

func newRPRawServer(m *reverseproxyManager, rule *rpRuleConfig, ln net.Listener) *rpRawServer {
	p := rule.DefaultProxy
	dt := 5 * time.Second
	if p.HttpTimeout > 0 && p.HttpTimeout < dt {
		dt = p.HttpTimeout
	}
	s := &rpRawServer{
		m:              m,
		ruleKey:        rule.Key,
		proxy:          p,
		target:         p.fast.target,
		ln:             ln,
		pool:           make(chan *rpRawBackendConn, 512),
		dialTimeout:    dt,
		headerTimeout:  p.HttpTimeout,
		smallBodyLimit: 32 << 10,
		disableStats:   rule.DisableStatistics,
		conns:          map[net.Conn]struct{}{},
	}
	return s
}

func (s *rpRawServer) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		_ = s.ln.Close()
		for {
			select {
			case bc := <-s.pool:
				_ = bc.conn.Close()
			default:
				goto drainConns
			}
		}
	drainConns:
		s.connMu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.connMu.Unlock()
	})
	return nil
}

func (s *rpRawServer) trackConn(c net.Conn, add bool) {
	s.connMu.Lock()
	if add {
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
	s.connMu.Unlock()
}

func (s *rpRawServer) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return err
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			return err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
		}
		st := &rpRawClientState{s: s, conn: c, br: bufio.NewReaderSize(c, 32*1024), copyBuf: make([]byte, 32*1024)}
		s.trackConn(c, true)
		go st.handleClient(c)
	}
}

func rpRawDialAddr(target *rpTarget) string {
	addr := target.host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		host := strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")
		addr = net.JoinHostPort(host, "80")
	}
	return addr
}

func (s *rpRawServer) getBackendConn() (*rpRawBackendConn, bool, error) {
	select {
	case bc := <-s.pool:
		if bc != nil && bc.conn != nil {
			return bc, true, nil
		}
	default:
	}
	c, err := net.DialTimeout("tcp", rpRawDialAddr(s.target), s.dialTimeout)
	if err != nil {
		return nil, false, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
		return &rpRawBackendConn{conn: c, tcp: tc}, false, nil
	}
	return &rpRawBackendConn{conn: c}, false, nil
}

func (s *rpRawServer) putBackendConn(bc *rpRawBackendConn, reusable bool) {
	if bc == nil {
		return
	}
	if reusable && !s.proxy.DisableLongConn && !s.closed.Load() {
		select {
		case s.pool <- bc:
			return
		default:
		}
	}
	_ = bc.conn.Close()
}

func rpAsciiLowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func rpBytesEqualFold(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if rpAsciiLowerByte(b[i]) != rpAsciiLowerByte(s[i]) {
			return false
		}
	}
	return true
}

func rpBytesEqualFoldBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if rpAsciiLowerByte(a[i]) != rpAsciiLowerByte(b[i]) {
			return false
		}
	}
	return true
}

func rpRawIsHopName(name []byte) bool {
	switch len(name) {
	case 2:
		return rpBytesEqualFold(name, "te")
	case 7:
		return rpBytesEqualFold(name, "upgrade")
	case 8:
		return rpBytesEqualFold(name, "trailer")
	case 10:
		return rpBytesEqualFold(name, "connection") || rpBytesEqualFold(name, "keep-alive")
	case 16:
		return rpBytesEqualFold(name, "proxy-connection")
	case 17:
		return rpBytesEqualFold(name, "transfer-encoding")
	case 19:
		return rpBytesEqualFold(name, "proxy-authenticate") || rpBytesEqualFold(name, "proxy-authorization")
	}
	return false
}

func rpRawConnectionTokens(list []byte) (closeTok, kaTok, upgradeTok, custom bool) {
	for len(list) > 0 {
		part := list
		if i := bytes.IndexByte(list, ','); i >= 0 {
			part = list[:i]
			list = list[i+1:]
		} else {
			list = nil
		}
		for len(part) > 0 && (part[0] == ' ' || part[0] == '\t') {
			part = part[1:]
		}
		for len(part) > 0 && (part[len(part)-1] == ' ' || part[len(part)-1] == '\t') {
			part = part[:len(part)-1]
		}
		if len(part) == 0 {
			continue
		}
		switch len(part) {
		case 5:
			if rpBytesEqualFold(part, "close") {
				closeTok = true
				continue
			}
		case 7:
			if rpBytesEqualFold(part, "upgrade") {
				upgradeTok = true
				continue
			}
		case 10:
			if rpBytesEqualFold(part, "keep-alive") {
				kaTok = true
				continue
			}
		}
		custom = true
	}
	return
}

func rpRawTokenListContains(list []byte, token string) bool {
	for len(list) > 0 {
		part := list
		if i := bytes.IndexByte(list, ','); i >= 0 {
			part = list[:i]
			list = list[i+1:]
		} else {
			list = nil
		}
		part = bytes.TrimSpace(part)
		if len(part) > 0 && rpBytesEqualFold(part, token) {
			return true
		}
	}
	return false
}

func rpRawTokenListContainsFold(list []byte, token []byte) bool {
	for len(list) > 0 {
		part := list
		if i := bytes.IndexByte(list, ','); i >= 0 {
			part = list[:i]
			list = list[i+1:]
		} else {
			list = nil
		}
		part = bytes.TrimSpace(part)
		if len(part) > 0 && rpBytesEqualFoldBytes(part, token) {
			return true
		}
	}
	return false
}

func rpRawParseHeaderBlock(block []byte, spans []rpRawHeaderSpan) ([]byte, []rpRawHeaderSpan, error) {
	nl := bytes.IndexByte(block, '\n')
	if nl < 0 {
		return nil, spans, errRawBadRequest
	}
	first := block[:nl]
	if len(first) > 0 && first[len(first)-1] == '\r' {
		first = first[:len(first)-1]
	}
	spans = spans[:0]
	pos := nl + 1
	for pos < len(block) {
		if block[pos] == '\r' || block[pos] == '\n' {
			break
		}
		n := bytes.IndexByte(block[pos:], '\n')
		if n < 0 {
			return first, spans, errRawBadRequest
		}
		lineEnd := pos + n + 1
		rawLine := block[pos:lineEnd]
		content := rawLine[:len(rawLine)-1]
		if len(content) > 0 && content[len(content)-1] == '\r' {
			content = content[:len(content)-1]
		}
		if len(content) == 0 {
			break
		}
		colon := bytes.IndexByte(content, ':')
		if colon <= 0 {
			return first, spans, errRawBadRequest
		}
		name := content[:colon]
		value := content[colon+1:]
		for len(value) > 0 && (value[0] == ' ' || value[0] == '\t') {
			value = value[1:]
		}
		for len(value) > 0 && (value[len(value)-1] == ' ' || value[len(value)-1] == '\t') {
			value = value[:len(value)-1]
		}
		spans = append(spans, rpRawHeaderSpan{name: name, value: value, line: rawLine})
		pos = lineEnd
	}
	return first, spans, nil
}

func rpRawHeaderValue(spans []rpRawHeaderSpan, name string) []byte {
	for _, h := range spans {
		if rpBytesEqualFold(h.name, name) {
			return h.value
		}
	}
	return nil
}

func rpRawHasHeader(spans []rpRawHeaderSpan, name string) bool {
	for _, h := range spans {
		if rpBytesEqualFold(h.name, name) {
			return true
		}
	}
	return false
}

func rpRawAllHeaderValues(spans []rpRawHeaderSpan, name string) [][]byte {
	var out [][]byte
	for _, h := range spans {
		if rpBytesEqualFold(h.name, name) {
			out = append(out, h.value)
		}
	}
	return out
}

func rpRawIsListed(spans []rpRawHeaderSpan, name []byte) bool {
	connVal := rpRawHeaderValue(spans, "Connection")
	if len(connVal) == 0 {
		return false
	}
	return rpRawTokenListContainsFold(connVal, name)
}

func rpRawParseUint(b []byte) (int64, bool) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
		if n > (1 << 62) {
			return 0, false
		}
	}
	return int64(n), true
}

func rpRawParseHexLine(line []byte) (int64, error) {
	line = bytes.TrimSpace(line)
	if i := bytes.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return 0, errRawBadRequest
	}
	var n int64
	for i := 0; i < len(line); i++ {
		c := line[i]
		var v int64
		switch {
		case c >= '0' && c <= '9':
			v = int64(c - '0')
		case c >= 'a' && c <= 'f':
			v = int64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v = int64(c-'A') + 10
		default:
			return 0, errRawBadRequest
		}
		n = n*16 + v
		if n > (1 << 50) {
			return 0, errRawBadRequest
		}
	}
	return n, nil
}

func rpRawStatusCode(first []byte) (int, []byte, bool) {
	sp := bytes.IndexByte(first, ' ')
	if sp < 0 {
		return 0, nil, false
	}
	rest := bytes.TrimLeft(first[sp+1:], " \t")
	if len(rest) < 3 {
		return 0, nil, false
	}
	code := 0
	for i := 0; i < 3; i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return 0, nil, false
		}
		code = code*10 + int(rest[i]-'0')
	}
	return code, first[sp:], true
}

func rpRawWriteAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func rpRawGrow(b []byte, add int) []byte {
	need := len(b) + add
	if cap(b) >= need {
		return b
	}
	n := make([]byte, len(b), need+neededGrow(need))
	copy(n, b)
	return n
}

func neededGrow(n int) int {
	if n < 4096 {
		return 4096
	}
	return n / 4
}

// rpRawReadResponseHeader reads from conn into buf until a header terminator is
// found. It returns header bytes, leftover body bytes already read, a possibly
// grown buffer and an error.
func rpRawReadResponseHeader(conn net.Conn, buf []byte, timeout time.Duration) (header, pending, newBuf []byte, err error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
	if len(buf) < 8192 {
		buf = make([]byte, 8192)
	}
	used := 0
	for {
		if used == len(buf) {
			if used >= 128<<10 {
				return nil, nil, buf, errRawHeaderTooLarge
			}
			nb := make([]byte, len(buf)*2)
			copy(nb, buf[:used])
			buf = nb
		}
		n, rerr := conn.Read(buf[used:])
		if n > 0 {
			used += n
			if idx := bytes.Index(buf[:used], []byte("\r\n\r\n")); idx >= 0 {
				end := idx + 4
				return buf[:end], buf[end:used], buf, nil
			}
			if idx := bytes.Index(buf[:used], []byte("\n\n")); idx >= 0 {
				end := idx + 2
				return buf[:end], buf[end:used], buf, nil
			}
		}
		if rerr != nil {
			return nil, nil, buf, rerr
		}
	}
}

// ---- client connection state ----

type rpRawClientState struct {
	s          *rpRawServer
	conn       net.Conn
	tcp        *net.TCPConn
	br         *bufio.Reader
	clientIP   string
	remoteAddr string
	respStatus int
	respBytes  int64
	reqBuf     []byte
	respBuf    []byte
	outBuf     []byte
	copyBuf    []byte
	spans      []rpRawHeaderSpan
}

var rpRawRespBufPool = sync.Pool{New: func() any {
	b := make([]byte, 8192)
	return &b
}}

func (st *rpRawClientState) readRequestHeader() ([]byte, error) {
	buf := st.reqBuf[:0]
	for {
		frag, err := st.br.ReadSlice('\n')
		if len(frag) > 0 {
			if len(buf)+len(frag) > 64<<10 {
				return nil, errRawHeaderTooLarge
			}
			buf = append(buf, frag...)
		}
		if err == nil {
			if bytes.Equal(frag, crlfBytes) || bytes.Equal(frag, []byte("\n")) {
				if len(buf) > len(frag) {
					st.reqBuf = buf
					return buf, nil
				}
			}
			continue
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return nil, err
	}
}

func (st *rpRawClientState) writeSimpleStatus(status int, text string) {
	hdr := "HTTP/1.1 " + strconv.Itoa(status) + " " + text + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	_ = rpRawWriteAll(st.conn, []byte(hdr))
}

func (st *rpRawClientState) handleClient(c net.Conn) {
	defer func() {
		st.s.trackConn(c, false)
		_ = c.Close()
	}()
	st.tcp, _ = c.(*net.TCPConn)
	if st.clientIP == "" {
		st.remoteAddr = c.RemoteAddr().String()
		addr := st.remoteAddr
		if i := strings.LastIndexByte(addr, ':'); i > 0 {
			if addr[0] == '[' {
				if j := strings.IndexByte(addr, ']'); j > 1 {
					st.clientIP = addr[1:j]
				}
			} else {
				st.clientIP = addr[:i]
			}
		}
		if st.clientIP == "" {
			st.clientIP = addr
		}
	}
	reqCount := 0
	for {
		if st.s.closed.Load() {
			return
		}
		reqCount++
		refreshDeadline := reqCount == 1 || reqCount&127 == 0
		if refreshDeadline {
			_ = c.SetReadDeadline(time.Now().Add(120 * time.Second))
		}
		reqBuf, err := st.readRequestHeader()
		if err != nil {
			if err == errRawHeaderTooLarge {
				st.writeSimpleStatus(431, "Request Header Fields Too Large")
			} else if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				st.writeSimpleStatus(400, "Bad Request")
			}
			return
		}
		if refreshDeadline {
			_ = c.SetReadDeadline(time.Time{})
		}
		if !st.handleRequest(reqBuf) {
			return
		}
	}
}

func (st *rpRawClientState) handleRequest(reqBuf []byte) bool {
	s := st.s
	m := s.m
	proxy := s.proxy
	f := proxy.fast
	target := s.target
	rt := m.runtimePtr.Load()

	first, spans, err := rpRawParseHeaderBlock(reqBuf, st.spans)
	if err != nil {
		st.writeSimpleStatus(400, "Bad Request")
		return false
	}
	st.spans = spans

	sp1 := bytes.IndexByte(first, ' ')
	if sp1 <= 0 {
		st.writeSimpleStatus(400, "Bad Request")
		return false
	}
	sp2 := bytes.IndexByte(first[sp1+1:], ' ')
	if sp2 <= 0 {
		st.writeSimpleStatus(400, "Bad Request")
		return false
	}
	method := first[:sp1]
	rawTarget := first[sp1+1 : sp1+1+sp2]
	version := first[sp1+1+sp2+1:]
	http11 := bytes.Equal(version, http11Bytes)
	http10 := bytes.Equal(version, http10Bytes)
	if !http11 && !http10 {
		st.writeSimpleStatus(505, "HTTP Version Not Supported")
		return false
	}

	var connVal, hostVal, originVal, uaVal, refererVal, upgradeVal, expectVal []byte
	for i := range spans {
		h := &spans[i]
		switch len(h.name) {
		case 4:
			if hostVal == nil && rpBytesEqualFold(h.name, "host") {
				hostVal = h.value
			}
		case 6:
			if originVal == nil && rpBytesEqualFold(h.name, "origin") {
				originVal = h.value
			} else if expectVal == nil && rpBytesEqualFold(h.name, "expect") {
				expectVal = h.value
			}
		case 7:
			if upgradeVal == nil && rpBytesEqualFold(h.name, "upgrade") {
				upgradeVal = h.value
			} else if refererVal == nil && rpBytesEqualFold(h.name, "referer") {
				refererVal = h.value
			}
		case 10:
			if connVal == nil && rpBytesEqualFold(h.name, "connection") {
				connVal = h.value
			} else if uaVal == nil && rpBytesEqualFold(h.name, "user-agent") {
				uaVal = h.value
			}
		}
	}
	closeToken, kaToken, upgradeToken, connCustom := rpRawConnectionTokens(connVal)
	clientKeepAlive := (http11 && !closeToken) || (http10 && kaToken && !closeToken)
	methodHead := len(method) == 4 && string(method) == "HEAD"
	isUpgrade := len(upgradeVal) > 0 && (upgradeToken || !http11)

	path, query, ok := rpRawSplitTarget(rawTarget)
	if !ok {
		st.writeSimpleStatus(400, "Bad Request")
		return false
	}
	reqPathStr := ""
	pathStr := func() string {
		if reqPathStr == "" {
			reqPathStr = string(path)
		}
		return reqPathStr
	}

	// Expect handling: satisfy 100-continue locally and strip it, otherwise 417.
	expect100 := false
	if len(expectVal) > 0 {
		if rpRawTokenListContains(expectVal, "100-continue") {
			expect100 = true
		} else {
			st.writeSimpleStatus(417, "Expectation Failed")
			return false
		}
	}

	if rt != nil && rt.globalUAHasFilter {
		if blocked, ok := rpUABlocked(rt.globalUA, string(uaVal)); ok && blocked {
			m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusForbidden, pathStr(), st.clientIP, true)
			return false
		}
	}

	if isUpgrade {
		return st.handleUpgrade(spans, method, rawTarget, path, query, hostVal, originVal, uaVal, refererVal, connVal, clientKeepAlive)
	}

	// Parse Content-Length / Transfer-Encoding.
	var hasCL bool
	var contentLen int64
	var clVal []byte
	for _, h := range spans {
		if rpBytesEqualFold(h.name, "Content-Length") {
			n, ok := rpRawParseUint(h.value)
			if !ok {
				st.writeSimpleStatus(400, "Bad Request")
				return false
			}
			if hasCL && n != contentLen {
				st.writeSimpleStatus(400, "Bad Request")
				return false
			}
			hasCL = true
			contentLen = n
			clVal = h.value
		}
	}
	_ = clVal
	chunked := false
	for _, h := range spans {
		if rpBytesEqualFold(h.name, "Transfer-Encoding") {
			if rpRawTokenListContains(h.value, "chunked") && !rpRawTokenListContains(h.value, "gzip") && !rpRawTokenListContains(h.value, "deflate") && !rpRawTokenListContains(h.value, "compress") {
				chunked = true
			} else {
				st.writeSimpleStatus(501, "Not Implemented")
				return false
			}
		}
	}
	if chunked && hasCL {
		st.writeSimpleStatus(400, "Bad Request")
		return false
	}
	if expect100 {
		if err := rpRawWriteAll(st.conn, []byte("HTTP/1.1 100 Continue\r\n\r\n")); err != nil {
			return false
		}
	}
	statsNeeded := !s.disableStats || proxy.EnableAccessLog
	var start time.Time
	if statsNeeded {
		start = time.Now()
	}
	bytesIn := rpRawRequestBytesIn(contentLen, hasCL, chunked, len(method), len(path), len(query))

	// Build the upstream request header (and small body when possible) in outBuf.
	out := st.outBuf[:0]
	out = append(out, method...)
	out = append(out, ' ')
	out = rpRawAppendTarget(out, target, path, query)
	out = append(out, " HTTP/1.1\r\n"...)

	actions := f.headers
	actionsLen := len(actions)
	// Host selection: original Host, target.Host, or BackendRequestHeaders Host override.
	hostMode := 0 // 0 original, 1 target, 2 action, 3 empty
	var hostActionVal string
	if proxy.UseTargetHost {
		hostMode = 1
	}
	if actionsLen > 0 {
		for _, a := range actions {
			if a.host {
				if a.hostDel {
					hostMode = 3
				} else {
					hostMode = 2
					hostActionVal = a.value
				}
			}
		}
	}
	out = append(out, "Host: "...)
	switch hostMode {
	case 1:
		out = append(out, target.host...)
	case 2:
		out = append(out, hostActionVal...)
	case 3:
	default:
		out = append(out, hostVal...)
	}
	out = append(out, crlfBytes...)

	var remoteExisting []byte
	if proxy.AddRemoteIP && f.remoteIPKey != "" {
		remoteExisting = rpRawHeaderValue(spans, f.remoteIPKey)
	}
	skipRemote := proxy.AddRemoteIP && f.remoteIPKey != ""
	skipProto := proxy.AddProto && f.protoKey != ""
	bridgeKeySkipped := actionsLen > 0 && rpRawActionMatchesKey(actions, "Lucky-Webauth-Internal-Bridge")
	remoteKeyAction := skipRemote && actionsLen > 0 && rpRawActionMatchesKey(actions, f.remoteIPKey)
	protoKeyAction := skipProto && actionsLen > 0 && rpRawActionMatchesKey(actions, f.protoKey)
	clKeyAction := actionsLen > 0 && rpRawActionMatchesKey(actions, "Content-Length")

	for _, h := range spans {
		name := h.name
		if rpBytesEqualFold(name, "Host") {
			continue
		}
		if rpRawIsHopName(name) {
			continue
		}
		if connCustom && rpRawTokenListContainsFold(connVal, name) {
			continue
		}
		if rpBytesEqualFold(name, "Lucky-Webauth-Internal-Bridge") {
			continue
		}
		if expect100 && rpBytesEqualFold(name, "Expect") {
			continue
		}
		if rpBytesEqualFold(name, "Content-Length") {
			continue
		}
		if actionsLen > 0 && rpRawActionMatches(actions, name) {
			continue
		}
		if skipRemote && rpBytesEqualFold(name, f.remoteIPKey) {
			continue
		}
		if skipProto && rpBytesEqualFold(name, f.protoKey) {
			continue
		}
		out = rpRawAppendOriginalHeader(out, h.line)
	}
	if !bridgeKeySkipped {
		out = append(out, "Lucky-Webauth-Internal-Bridge: "...)
		out = append(out, rpBridgePrefix...)
		out = strconv.AppendUint(out, rpBridgeSeq.Add(1), 36)
		out = append(out, crlfBytes...)
	}
	if skipRemote && !remoteKeyAction {
		out = append(out, f.remoteIPKey...)
		out = append(out, ": "...)
		if len(remoteExisting) > 0 && len(bytes.TrimSpace(remoteExisting)) > 0 {
			out = append(out, remoteExisting...)
			out = append(out, ", "...)
		}
		out = append(out, st.clientIP...)
		out = append(out, crlfBytes...)
	}
	if skipProto && !protoKeyAction {
		out = append(out, f.protoKey...)
		out = append(out, ": http"...)
		out = append(out, crlfBytes...)
	}
	if hasCL && !clKeyAction {
		out = append(out, "Content-Length: "...)
		out = strconv.AppendInt(out, contentLen, 10)
		out = append(out, crlfBytes...)
	}
	if chunked {
		out = append(out, "Transfer-Encoding: chunked\r\n"...)
	}
	if actionsLen > 0 {
		for _, a := range actions {
			if a.host || a.del {
				continue
			}
			out = append(out, a.key...)
			out = append(out, ": "...)
			out = append(out, a.value...)
			out = append(out, crlfBytes...)
		}
	}
	out = append(out, crlfBytes...)
	st.outBuf = out

	// Small request bodies are coalesced into the same write as headers.
	bodyInOut := false
	smallReqLimit := int64(16 << 10)
	if !chunked && hasCL && contentLen > 0 && contentLen <= smallReqLimit {
		start := len(out)
		out = rpRawGrow(out, int(contentLen))
		out = out[:start+int(contentLen)]
		if _, err := io.ReadFull(st.br, out[start:]); err != nil {
			return false
		}
		st.outBuf = out
		bodyInOut = true
	}
	hasBody := chunked || (hasCL && contentLen > 0)
	retrySafe := !hasBody || bodyInOut
	idempotent := methodHead || bytes.Equal(method, []byte("GET")) || bytes.Equal(method, []byte("HEAD")) || bytes.Equal(method, []byte("OPTIONS"))
	canRetry := retrySafe && idempotent

	for attempt := 0; attempt < 2; attempt++ {
		bc, reused, derr := s.getBackendConn()
		if derr != nil {
			keep := false
			if !hasBody || bodyInOut {
				keep = clientKeepAlive
			}
			m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, pathStr(), st.clientIP, !keep)
			if statsNeeded {
				m.recordRawProxyResult(s.ruleKey, proxy, http.StatusBadGateway, bytesIn, 0, target.raw, derr.Error(), time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
			}
			return keep
		}
		if werr := rpRawWriteAll(bc.conn, st.outBuf); werr != nil {
			_ = bc.conn.Close()
			if canRetry && reused && attempt == 0 {
				continue
			}
			keep := false
			if !hasBody || bodyInOut {
				keep = clientKeepAlive
			}
			m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, pathStr(), st.clientIP, !keep)
			if statsNeeded {
				m.recordRawProxyResult(s.ruleKey, proxy, http.StatusBadGateway, bytesIn, 0, target.raw, werr.Error(), time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
			}
			return keep
		}
		if chunked {
			if err := st.relayChunkedRequestBody(bc); err != nil {
				_ = bc.conn.Close()
				if statsNeeded {
					m.recordRawProxyResult(s.ruleKey, proxy, http.StatusBadGateway, bytesIn, 0, target.raw, err.Error(), time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
				}
				return false
			}
		} else if hasCL && contentLen > 0 && !bodyInOut {
			if err := st.forwardLargeRequestBody(bc, contentLen); err != nil {
				_ = bc.conn.Close()
				if statsNeeded {
					m.recordRawProxyResult(s.ruleKey, proxy, http.StatusBadGateway, bytesIn, 0, target.raw, err.Error(), time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
				}
				return false
			}
		}

		buf := st.respBuf
		if len(buf) < 8192 {
			buf = make([]byte, 8192)
		}
		var hdr, pending, newBuf []byte
		for {
			hdr, pending, newBuf, err = rpRawReadResponseHeader(bc.conn, buf, s.headerTimeout)
			if err != nil {
				break
			}
			if sp := bytes.IndexByte(hdr, ' '); sp >= 0 && sp+3 < len(hdr) {
				c0, c1, c2 := hdr[sp+1], hdr[sp+2], hdr[sp+3]
				if c0 >= '1' && c0 <= '1' && c1 >= '0' && c1 <= '9' && c2 >= '0' && c2 <= '9' {
					code := int(c0-'0')*100 + int(c1-'0')*10 + int(c2-'0')
					if code >= 100 && code < 200 && code != 101 {
						// Skip interim 1xx responses (100-continue was handled locally).
						if len(pending) > 0 || newBuf == nil {
							err = errRawBadRequest
							break
						}
						buf = newBuf[:cap(newBuf)]
						continue
					}
				}
			}
			break
		}
		if newBuf != nil {
			buf = newBuf
		}
		st.respBuf = buf
		if err != nil {
			_ = bc.conn.Close()
			if canRetry && reused && attempt == 0 {
				continue
			}
			keep := false
			if !hasBody || bodyInOut {
				keep = clientKeepAlive
			}
			m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, pathStr(), st.clientIP, !keep)
			if statsNeeded {
				m.recordRawProxyResult(s.ruleKey, proxy, http.StatusBadGateway, bytesIn, 0, target.raw, err.Error(), time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
			}
			return keep
		}

		keep, reusable := st.handleBackendResponse(bc, hdr, pending, methodHead, http10, clientKeepAlive, originVal, reqPathStr, proxy, f, rt)
		s.putBackendConn(bc, reusable)
		if statsNeeded {
			m.recordRawProxyResult(s.ruleKey, proxy, st.respStatus, bytesIn, st.respBytes, target.raw, "", time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
		}
		return keep
	}
	return false
}

func rpRawActionMatchesKey(actions []rpFastHeader, key string) bool {
	for _, a := range actions {
		if a.host {
			continue
		}
		if rpBytesEqualFold([]byte(a.key), key) {
			return true
		}
	}
	return false
}

func rpRawActionMatches(actions []rpFastHeader, name []byte) bool {
	for _, a := range actions {
		if a.host {
			continue
		}
		if rpBytesEqualFold(name, a.key) {
			return true
		}
	}
	return false
}

func rpRawAppendOriginalHeader(out []byte, line []byte) []byte {
	if len(line) == 0 {
		return out
	}
	if line[len(line)-1] == '\n' {
		if len(line) >= 2 && line[len(line)-2] == '\r' {
			return append(out, line...)
		}
		out = append(out, line[:len(line)-1]...)
		return append(out, crlfBytes...)
	}
	out = append(out, line...)
	return append(out, crlfBytes...)
}

func rpRawSplitTarget(target []byte) (path, query []byte, ok bool) {
	if len(target) == 0 {
		return nil, nil, false
	}
	if target[0] != '/' && !bytes.Equal(target, []byte("*")) {
		idx := bytes.Index(target, []byte("://"))
		if idx <= 0 {
			return nil, nil, false
		}
		rest := target[idx+3:]
		if slash := bytes.IndexByte(rest, '/'); slash >= 0 {
			target = rest[slash:]
		} else {
			target = slashBytes
		}
	}
	if q := bytes.IndexByte(target, '?'); q >= 0 {
		return target[:q], target[q+1:], true
	}
	return target, nil, true
}

func rpRawAppendTarget(out []byte, target *rpTarget, path, query []byte) []byte {
	if target.rawPrefix != "" {
		out = append(out, target.rawPrefix...)
		if len(path) == 0 || path[0] != '/' {
			out = append(out, '/')
		}
		out = append(out, path...)
	} else {
		if len(path) == 0 {
			out = append(out, '/')
		} else {
			out = append(out, path...)
		}
	}
	if target.rawQuery != "" || len(query) > 0 {
		out = append(out, '?')
		if target.rawQuery != "" {
			out = append(out, target.rawQuery...)
		}
		if len(query) > 0 {
			if target.rawQuery != "" {
				out = append(out, '&')
			}
			out = append(out, query...)
		}
	}
	return out
}

func (st *rpRawClientState) forwardLargeRequestBody(bc *rpRawBackendConn, cl int64) error {
	rem := cl
	for rem > 0 && st.br.Buffered() > 0 {
		take := st.br.Buffered()
		if int64(take) > rem {
			take = int(rem)
		}
		if take > len(st.copyBuf) {
			take = len(st.copyBuf)
		}
		if _, err := io.ReadFull(st.br, st.copyBuf[:take]); err != nil {
			return err
		}
		if err := rpRawWriteAll(bc.conn, st.copyBuf[:take]); err != nil {
			return err
		}
		rem -= int64(take)
	}
	if rem > 0 && st.tcp != nil && bc.tcp != nil {
		n, err := bc.tcp.ReadFrom(io.LimitReader(st.tcp, rem))
		if err != nil {
			return err
		}
		if n != rem {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	for rem > 0 {
		take := int64(len(st.copyBuf))
		if take > rem {
			take = rem
		}
		if _, err := io.ReadFull(st.br, st.copyBuf[:take]); err != nil {
			return err
		}
		if err := rpRawWriteAll(bc.conn, st.copyBuf[:take]); err != nil {
			return err
		}
		rem -= take
	}
	return nil
}

func (st *rpRawClientState) relayChunkedRequestBody(bc *rpRawBackendConn) error {
	for {
		line, err := st.br.ReadSlice('\n')
		if err != nil {
			return err
		}
		if err := rpRawWriteAll(bc.conn, line); err != nil {
			return err
		}
		size, err := rpRawParseHexLine(bytes.TrimSpace(line))
		if err != nil {
			return err
		}
		if size == 0 {
			for {
				tl, err := st.br.ReadSlice('\n')
				if err != nil {
					return err
				}
				if err := rpRawWriteAll(bc.conn, tl); err != nil {
					return err
				}
				if bytes.Equal(tl, crlfBytes) || bytes.Equal(tl, []byte("\n")) {
					return nil
				}
			}
		}
		rem := size
		for rem > 0 {
			take := int64(len(st.copyBuf))
			if take > rem {
				take = rem
			}
			if _, err := io.ReadFull(st.br, st.copyBuf[:take]); err != nil {
				return err
			}
			if err := rpRawWriteAll(bc.conn, st.copyBuf[:take]); err != nil {
				return err
			}
			rem -= take
		}
		var crlf [2]byte
		if _, err := io.ReadFull(st.br, crlf[:]); err != nil {
			return err
		}
		if err := rpRawWriteAll(bc.conn, crlf[:]); err != nil {
			return err
		}
	}
}

func (st *rpRawClientState) handleBackendResponse(bc *rpRawBackendConn, hdr, pending []byte, methodHead, http10, clientKeepAlive bool, originVal []byte, reqPath string, proxy *rpProxyConfig, f *rpProxyFast, rt *rpRuntime) (keepClient bool, reusable bool) {
	_ = reqPath
	first, spans, err := rpRawParseHeaderBlock(hdr, st.spans)
	if err != nil {
		st.respStatus = http.StatusBadGateway
		st.respBytes = 0
		st.s.m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, "", st.clientIP, true)
		return false, false
	}
	st.spans = spans
	code, statusSuffix, ok := rpRawStatusCode(first)
	if !ok {
		st.respStatus = http.StatusBadGateway
		st.respBytes = 0
		st.s.m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, "", st.clientIP, true)
		return false, false
	}
	st.respStatus = code
	st.respBytes = 0
	var respConn []byte
	chunked := false
	var hasCL bool
	var cl int64
	for i := range spans {
		h := &spans[i]
		switch len(h.name) {
		case 10:
			if respConn == nil && rpBytesEqualFold(h.name, "connection") {
				respConn = h.value
			}
		case 14:
			if rpBytesEqualFold(h.name, "content-length") {
				n, ok := rpRawParseUint(h.value)
				if !ok {
					st.respStatus = http.StatusBadGateway
					st.s.m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, "", st.clientIP, true)
					return false, false
				}
				if hasCL && n != cl {
					st.respStatus = http.StatusBadGateway
					st.s.m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, "", st.clientIP, true)
					return false, false
				}
				hasCL = true
				cl = n
			}
		case 17:
			if rpBytesEqualFold(h.name, "transfer-encoding") && rpRawTokenListContains(h.value, "chunked") {
				chunked = true
			}
		}
	}
	respClose, respKA, respUpgrade, respConnCustom := rpRawConnectionTokens(respConn)
	_ = respUpgrade
	backendWillClose := respClose || (bytes.HasPrefix(first, http10Bytes) && !respKA)
	if code == 101 {
		// Unexpected upgrade response on a normal request; close both.
		st.respStatus = http.StatusBadGateway
		_ = rpRawWriteAll(st.conn, hdr)
		return false, false
	}
	noBody := methodHead || code == 204 || code == 304 || (code >= 100 && code < 200)
	closeDelimited := !noBody && !hasCL && !chunked

	out := st.outBuf[:0]
	out = append(out, "HTTP/1.1"...)
	if len(statusSuffix) > 0 {
		out = append(out, statusSuffix...)
	} else {
		out = append(out, ' ')
		out = strconv.AppendInt(out, int64(code), 10)
		out = append(out, ' ')
		out = append(out, http.StatusText(code)...)
	}
	out = append(out, crlfBytes...)
	closeClient := !clientKeepAlive || closeDelimited
	corsSkip := proxy.EnableCrossDomain
	for _, h := range spans {
		name := h.name
		if rpRawIsHopName(name) {
			continue
		}
		if respConnCustom && rpRawTokenListContainsFold(respConn, name) {
			continue
		}
		if chunked && rpBytesEqualFold(name, "Content-Length") {
			continue
		}
		if corsSkip && (rpBytesEqualFold(name, "Access-Control-Allow-Origin") || rpBytesEqualFold(name, "Access-Control-Allow-Methods") || rpBytesEqualFold(name, "Access-Control-Allow-Headers")) {
			continue
		}
		out = rpRawAppendOriginalHeader(out, h.line)
	}
	if proxy.EnableCrossDomain {
		allow := proxy.CustomCrossDomain
		out = append(out, "Access-Control-Allow-Origin: "...)
		if allow != "" {
			out = rpRawAppendSanitized(out, []byte(allow))
		} else if len(originVal) > 0 {
			out = rpRawAppendSanitized(out, originVal)
		} else {
			out = append(out, '*')
		}
		out = append(out, crlfBytes...)
		out = append(out, "Access-Control-Allow-Methods: "...)
		out = append(out, f.corsMethods...)
		out = append(out, crlfBytes...)
		out = append(out, "Access-Control-Allow-Headers: *\r\n"...)
	}
	if chunked {
		out = append(out, "Transfer-Encoding: chunked\r\n"...)
	}
	if closeClient {
		out = append(out, "Connection: close\r\n"...)
	} else if http10 {
		out = append(out, "Connection: keep-alive\r\n"...)
	}
	out = append(out, crlfBytes...)
	st.outBuf = out

	if noBody {
		if err := rpRawWriteAll(st.conn, out); err != nil {
			return false, false
		}
		reuse := !backendWillClose && len(pending) == 0
		return !closeClient, reuse
	}
	if chunked {
		if err := rpRawWriteAll(st.conn, out); err != nil {
			return false, false
		}
		dirty, payload, err := st.relayChunkedResponse(bc, pending)
		st.respBytes = payload
		if err != nil {
			return false, false
		}
		reuse := !backendWillClose && !dirty
		return !closeClient, reuse
	}
	if closeDelimited {
		out = append(out, pending...)
		if err := rpRawWriteAll(st.conn, out); err != nil {
			return false, false
		}
		n, _ := io.Copy(st.conn, bc.conn)
		st.respBytes = int64(len(pending)) + n
		return false, false
	}
	// Content-Length framed response.
	if !hasCL {
		// Should have been closeDelimited; defensive.
		out = append(out, pending...)
		_ = rpRawWriteAll(st.conn, out)
		return false, false
	}
	take := len(pending)
	extra := false
	if int64(take) > cl {
		take = int(cl)
		extra = true
	}
	st.respBytes = cl
	if cl <= st.s.smallBodyLimit {
		if take > 0 {
			out = append(out, pending[:take]...)
		}
		rem := cl - int64(take)
		if rem > 0 {
			start := len(out)
			out = rpRawGrow(out, int(rem))
			out = out[:start+int(rem)]
			if _, err := io.ReadFull(bc.conn, out[start:]); err != nil {
				return false, false
			}
		}
		st.outBuf = out
		if err := rpRawWriteAll(st.conn, out); err != nil {
			return false, false
		}
		reuse := !backendWillClose && !extra
		return !closeClient, reuse
	}
	if take > 0 {
		out = append(out, pending[:take]...)
	}
	st.outBuf = out
	if err := rpRawWriteAll(st.conn, out); err != nil {
		return false, false
	}
	rem := cl - int64(take)
	if rem > 0 {
		if err := rpRawSpliceN(st.conn, bc.conn, rem); err != nil {
			return false, false
		}
	}
	reuse := !backendWillClose && !extra
	return !closeClient, reuse
}

func rpRawAppendSanitized(out []byte, b []byte) []byte {
	for len(b) > 0 {
		i := bytes.IndexAny(b, "\r\n")
		if i < 0 {
			return append(out, b...)
		}
		out = append(out, b[:i]...)
		out = append(out, ' ')
		b = b[i+1:]
	}
	return out
}

func rpRawSpliceN(dst net.Conn, src net.Conn, n int64) error {
	if n <= 0 {
		return nil
	}
	if dt, ok := dst.(*net.TCPConn); ok {
		if _, ok2 := src.(*net.TCPConn); ok2 {
			written, err := dt.ReadFrom(io.LimitReader(src, n))
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
	}
	buf := rpCopyBufPool.Get().(*[]byte)
	defer rpCopyBufPool.Put(buf)
	written, err := io.CopyBuffer(dst, io.LimitReader(src, n), *buf)
	if err != nil {
		return err
	}
	if written != n {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func rpRawCopyN(dst io.Writer, src io.Reader, n int64, buf []byte) error {
	for n > 0 {
		take := int64(len(buf))
		if take > n {
			take = n
		}
		if _, err := io.ReadFull(src, buf[:take]); err != nil {
			return err
		}
		if err := rpRawWriteAll(dst, buf[:take]); err != nil {
			return err
		}
		n -= take
	}
	return nil
}

func (st *rpRawClientState) relayChunkedResponse(bc *rpRawBackendConn, pending []byte) (bool, int64, error) {
	var src io.Reader = bc.conn
	if len(pending) > 0 {
		src = io.MultiReader(bytes.NewReader(pending), bc.conn)
	}
	br := bufio.NewReaderSize(src, 32*1024)
	var payload int64
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return true, payload, err
		}
		if err := rpRawWriteAll(st.conn, line); err != nil {
			return true, payload, err
		}
		size, err := rpRawParseHexLine(line)
		if err != nil {
			return true, payload, err
		}
		if size == 0 {
			for {
				tl, err := br.ReadSlice('\n')
				if err != nil {
					return true, payload, err
				}
				if err := rpRawWriteAll(st.conn, tl); err != nil {
					return true, payload, err
				}
				if bytes.Equal(tl, crlfBytes) || bytes.Equal(tl, []byte("\n")) {
					return br.Buffered() > 0, payload, nil
				}
			}
		}
		payload += size
		if err := rpRawCopyN(st.conn, br, size, st.copyBuf); err != nil {
			return true, payload, err
		}
		var crlf [2]byte
		if _, err := io.ReadFull(br, crlf[:]); err != nil {
			return true, payload, err
		}
		if err := rpRawWriteAll(st.conn, crlf[:]); err != nil {
			return true, payload, err
		}
	}
}

func (m *reverseproxyManager) writeRawErrorResponse(conn net.Conn, rt *rpRuntime, groupID string, status int, reqPath, clientIP string, closeConn bool) {
	cfg := map[string]any(nil)
	if rt != nil {
		cfg = rt.errConfig
	}
	ct, body := rpResolveErrorResponse(cfg, m.defaults, groupID, status, reqPath, clientIP, false, false)
	out := make([]byte, 0, 192+len(body))
	out = append(out, "HTTP/1.1 "...)
	out = strconv.AppendInt(out, int64(status), 10)
	out = append(out, ' ')
	out = append(out, http.StatusText(status)...)
	out = append(out, "\r\nContent-Type: "...)
	out = append(out, ct...)
	out = append(out, "\r\nCache-Control: no-store\r\nContent-Length: "...)
	out = strconv.AppendInt(out, int64(len(body)), 10)
	out = append(out, crlfBytes...)
	if closeConn {
		out = append(out, "Connection: close\r\n"...)
	}
	out = append(out, crlfBytes...)
	out = append(out, body...)
	_ = rpRawWriteAll(conn, out)
}

func (st *rpRawClientState) handleUpgrade(spans []rpRawHeaderSpan, method, rawTarget, path, query, hostVal, originVal, uaVal, refererVal, connVal []byte, clientKeepAlive bool) bool {
	s := st.s
	m := s.m
	proxy := s.proxy
	f := proxy.fast
	target := s.target
	rt := m.runtimePtr.Load()
	statsNeeded := !s.disableStats || proxy.EnableAccessLog
	var start time.Time
	if statsNeeded {
		start = time.Now()
	}
	bytesIn := int64(len(method) + len(path) + len(query) + 64)
	out := st.outBuf[:0]
	out = append(out, method...)
	out = append(out, ' ')
	out = rpRawAppendTarget(out, target, path, query)
	out = append(out, " HTTP/1.1\r\n"...)
	hostMode := 0
	var hostActionVal string
	if proxy.UseTargetHost {
		hostMode = 1
	}
	actions := f.headers
	for _, a := range actions {
		if a.host {
			if a.hostDel {
				hostMode = 3
			} else {
				hostMode = 2
				hostActionVal = a.value
			}
		}
	}
	out = append(out, "Host: "...)
	switch hostMode {
	case 1:
		out = append(out, target.host...)
	case 2:
		out = append(out, hostActionVal...)
	case 3:
	default:
		out = append(out, hostVal...)
	}
	out = append(out, crlfBytes...)
	skipRemote := proxy.AddRemoteIP && f.remoteIPKey != ""
	skipProto := proxy.AddProto && f.protoKey != ""
	for _, h := range spans {
		name := h.name
		if rpBytesEqualFold(name, "Host") || rpBytesEqualFold(name, "Proxy-Connection") || rpBytesEqualFold(name, "Lucky-Webauth-Internal-Bridge") {
			continue
		}
		if len(actions) > 0 && rpRawActionMatches(actions, name) {
			continue
		}
		if skipRemote && rpBytesEqualFold(name, f.remoteIPKey) {
			continue
		}
		if skipProto && rpBytesEqualFold(name, f.protoKey) {
			continue
		}
		out = rpRawAppendOriginalHeader(out, h.line)
	}
	if !(len(actions) > 0 && rpRawActionMatchesKey(actions, "Lucky-Webauth-Internal-Bridge")) {
		out = append(out, "Lucky-Webauth-Internal-Bridge: "...)
		out = append(out, rpNextBridge()...)
		out = append(out, crlfBytes...)
	}
	if skipRemote && !(len(actions) > 0 && rpRawActionMatchesKey(actions, f.remoteIPKey)) {
		out = append(out, f.remoteIPKey...)
		out = append(out, ": "...)
		if existing := rpRawHeaderValue(spans, f.remoteIPKey); len(existing) > 0 {
			out = append(out, existing...)
			out = append(out, ", "...)
		}
		out = append(out, st.clientIP...)
		out = append(out, crlfBytes...)
	}
	if skipProto && !(len(actions) > 0 && rpRawActionMatchesKey(actions, f.protoKey)) {
		out = append(out, f.protoKey...)
		out = append(out, ": http\r\n"...)
	}
	for _, a := range actions {
		if a.host || a.del {
			continue
		}
		out = append(out, a.key...)
		out = append(out, ": "...)
		out = append(out, a.value...)
		out = append(out, crlfBytes...)
	}
	out = append(out, crlfBytes...)
	st.outBuf = out

	bc, _, derr := s.getBackendConn()
	if derr != nil {
		m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, string(path), st.clientIP, true)
		if statsNeeded {
			m.recordRawProxyResult(s.ruleKey, proxy, http.StatusBadGateway, bytesIn, 0, target.raw, derr.Error(), time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
		}
		return false
	}
	if err := rpRawWriteAll(bc.conn, out); err != nil {
		_ = bc.conn.Close()
		m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, string(path), st.clientIP, true)
		if statsNeeded {
			m.recordRawProxyResult(s.ruleKey, proxy, http.StatusBadGateway, bytesIn, 0, target.raw, err.Error(), time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
		}
		return false
	}
	// Upgrade requests are normally bodyless; forward a Content-Length body if present.
	if clv := rpRawHeaderValue(spans, "Content-Length"); len(clv) > 0 {
		if cl, ok := rpRawParseUint(clv); ok && cl > 0 {
			if err := st.forwardLargeRequestBody(bc, cl); err != nil {
				_ = bc.conn.Close()
				return false
			}
		}
	}
	bufPtr := rpRawRespBufPool.Get().(*[]byte)
	buf := *bufPtr
	rhdr, pending, newBuf, rerr := rpRawReadResponseHeader(bc.conn, buf, s.headerTimeout)
	if newBuf != nil {
		buf = newBuf
	}
	if rerr != nil {
		if cap(buf) <= 256<<10 {
			b := buf[:cap(buf)]
			*bufPtr = b
			rpRawRespBufPool.Put(bufPtr)
		}
		_ = bc.conn.Close()
		m.writeRawErrorResponse(st.conn, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, string(path), st.clientIP, true)
		if statsNeeded {
			m.recordRawProxyResult(s.ruleKey, proxy, http.StatusBadGateway, bytesIn, 0, target.raw, rerr.Error(), time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
		}
		return false
	}
	firstResp, respSpans, perr := rpRawParseHeaderBlock(rhdr, st.spans)
	if perr == nil {
		if code, _, ok := rpRawStatusCode(firstResp); ok && code == 101 {
			_ = rpRawWriteAll(st.conn, rhdr)
			if len(pending) > 0 {
				_ = rpRawWriteAll(st.conn, pending)
			}
			if cap(buf) <= 256<<10 {
				b := buf[:cap(buf)]
				*bufPtr = b
				rpRawRespBufPool.Put(bufPtr)
			}
			done := make(chan struct{}, 2)
			go func() {
				_, _ = io.Copy(bc.conn, st.br)
				done <- struct{}{}
			}()
			go func() {
				_, _ = io.Copy(st.conn, bc.conn)
				done <- struct{}{}
			}()
			<-done
			_ = st.conn.Close()
			_ = bc.conn.Close()
			<-done
			if statsNeeded {
				m.recordRawProxyResult(s.ruleKey, proxy, http.StatusSwitchingProtocols, bytesIn, 0, target.raw, "", time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
			}
			return false
		}
	}
	st.spans = respSpans
	keep, reusable := st.handleBackendResponse(bc, rhdr, pending, false, false, clientKeepAlive, originVal, "", proxy, f, rt)
	if cap(buf) <= 256<<10 {
		b := buf[:cap(buf)]
		*bufPtr = b
		rpRawRespBufPool.Put(bufPtr)
	}
	s.putBackendConn(bc, reusable)
	if statsNeeded {
		m.recordRawProxyResult(s.ruleKey, proxy, st.respStatus, bytesIn, st.respBytes, target.raw, "", time.Since(start), method, path, query, hostVal, st.clientIP, uaVal, refererVal)
	}
	return keep
}

func (m *reverseproxyManager) rpRawEligible(rule *rpRuleConfig) bool {
	if rule == nil || rule.EnableTLS || rule.DefaultProxy == nil || len(rule.SubRules) != 0 {
		return false
	}
	if rule.Network == "unix" {
		return false
	}
	p := rule.DefaultProxy
	if p.fast == nil || !p.fast.ready || p.fast.target == nil {
		return false
	}
	if p.fast.target.scheme != "http" {
		return false
	}
	if p.EnableBasicAuth || p.WebAuth || len(p.UserAgentfilter) > 0 || len(p.UserAgentRegex) > 0 {
		return false
	}
	return true
}

func rpRawRequestBytesIn(contentLen int64, hasCL, chunked bool, methodLen, pathLen, queryLen int) int64 {
	n := int64(0)
	if hasCL && !chunked && contentLen > 0 {
		n = contentLen
	}
	uriLen := pathLen
	if queryLen > 0 {
		uriLen += 1 + queryLen
	}
	return n + int64(methodLen+uriLen+64)
}

func (m *reverseproxyManager) recordRawProxyResult(ruleKey string, proxy *rpProxyConfig, status int, bytesIn, bytesOut int64, target, errMsg string, duration time.Duration, method, path, query, host []byte, ip string, ua, referer []byte) {
	if proxy == nil {
		return
	}
	needLog := proxy.EnableAccessLog
	needTime := needLog || errMsg != ""
	var now time.Time
	if needTime {
		now = time.Now()
	}
	var methodStr, uriStr, pathStr, hostStr, uaStr, refererStr string
	if needLog {
		pathStr = string(path)
		uriStr = pathStr
		if len(query) > 0 {
			uriStr += "?" + string(query)
		}
		methodStr = string(method)
		hostStr = string(host)
		uaStr = string(ua)
		refererStr = string(referer)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordProxyStatsLocked(ruleKey, proxy, status, bytesIn, bytesOut)
	var logTime string
	if needTime {
		logTime = m.logTimeLocked(now)
	}
	if needLog {
		key := rpLogKey(ruleKey, proxy.Key)
		m.appendAccessLogLocked(key, logTime, methodStr, uriStr, pathStr, hostStr, ip, status, bytesIn, bytesOut, duration.Milliseconds(), uaStr, refererStr, target, errMsg)
	}
	if errMsg != "" {
		if !needLog {
			pathStr = string(path)
		}
		key := rpLogKey(ruleKey, proxy.Key)
		be := map[string]any{
			"Time": logTime, "Target": target,
			"Path": pathStr, "Error": errMsg, "StatusCode": status,
		}
		list := append(m.backendErrs[key], be)
		if len(list) > 20 {
			list = list[len(list)-20:]
		}
		m.backendErrs[key] = list
	}
}
