package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// rpTarget is a pre-parsed immutable upstream target.
type rpTarget struct {
	raw       string
	scheme    string
	host      string
	path      string
	rawQuery  string
	rawPrefix string
}

type rpPoolNode struct {
	target *rpTarget
	weight int
}

type rpFastHeader struct {
	key     string
	value   string
	del     bool
	host    bool
	hostDel bool
}

// rpProxyFast holds immutable per-runtime compiled state for the reverse-proxy
// hot path. It is rebuilt whenever the manager runtime snapshot is rebuilt.
type rpProxyFast struct {
	ready       bool
	target      *rpTarget
	locations   []*rpTarget
	poolMode    bool
	pool        []rpPoolNode
	poolHash    bool
	poolTotal   int
	rr          atomic.Uint64
	headers     []rpFastHeader
	transport   *http.Transport
	corsMethods string
	remoteIPKey string
	protoKey    string
}

func rpBuildFastTarget(raw string) (*rpTarget, error) {
	u, err := rpParseTarget(raw)
	if err != nil {
		return nil, err
	}
	esc := u.EscapedPath()
	if esc == "/" {
		esc = ""
	}
	return &rpTarget{raw: raw, scheme: u.Scheme, host: u.Host, path: u.Path, rawQuery: u.RawQuery, rawPrefix: strings.TrimSuffix(esc, "/")}, nil
}

func rpCanonicalHeaderKey(k string) string {
	if k == "" {
		return ""
	}
	return http.CanonicalHeaderKey(k)
}

func (m *reverseproxyManager) compileRPProxy(p *rpProxyConfig) {
	if p == nil {
		return
	}
	f := &rpProxyFast{
		remoteIPKey: rpCanonicalHeaderKey(p.AddRemoteIPKey),
		protoKey:    rpCanonicalHeaderKey(p.AddProtoKey),
		transport:   m.getTransport(p),
	}
	if p.EnableCrossDomain {
		f.corsMethods = p.CustomCrossMethods
		if f.corsMethods == "" {
			f.corsMethods = "GET, POST, PUT, DELETE, OPTIONS"
		}
	}
	if len(p.BackendRequestHeaders) > 0 {
		f.headers = make([]rpFastHeader, 0, len(p.BackendRequestHeaders))
		for _, hm := range p.BackendRequestHeaders {
			name := stringField(hm, "Name")
			if name == "" {
				continue
			}
			action := strings.ToLower(stringField(hm, "Action"))
			del := action == "delete" || action == "remove"
			if strings.EqualFold(name, "Host") {
				f.headers = append(f.headers, rpFastHeader{host: true, hostDel: del, value: stringField(hm, "Value")})
				continue
			}
			f.headers = append(f.headers, rpFastHeader{key: rpCanonicalHeaderKey(name), value: stringField(hm, "Value"), del: del})
		}
	}

	inPool := false
	if p.BackendPool != nil {
		if nodesArr, ok := p.BackendPool["Nodes"].([]any); ok && len(nodesArr) > 0 {
			inPool = true
			f.poolMode = true
			policy := strings.ToLower(stringField(p.BackendPool, "Policy"))
			f.poolHash = strings.Contains(policy, "ip_hash")
			okAll := true
			for _, e := range nodesArr {
				nm, ok := e.(map[string]any)
				if !ok {
					continue
				}
				enabled := true
				if v, ok := nm["Enabled"].(bool); ok {
					enabled = v
				}
				if !enabled {
					continue
				}
				addr := stringField(nm, "Address")
				if addr == "" {
					continue
				}
				w := rpToInt(nm["Weight"], 1)
				if w <= 0 {
					w = 1
				}
				t, err := rpBuildFastTarget(addr)
				if err != nil {
					okAll = false
					break
				}
				f.pool = append(f.pool, rpPoolNode{target: t, weight: w})
				f.poolTotal += w
			}
			if okAll {
				f.ready = true
			}
			p.fast = f
			return
		}
	}
	if !inPool {
		if len(p.Locations) > 0 {
			all := make([]*rpTarget, 0, len(p.Locations))
			okAll := true
			for _, loc := range p.Locations {
				t, err := rpBuildFastTarget(loc)
				if err != nil {
					okAll = false
					break
				}
				all = append(all, t)
			}
			if okAll && len(all) > 0 {
				f.locations = all
				if len(all) == 1 {
					f.target = all[0]
				}
				f.ready = true
			}
		}
	}
	p.fast = f
}

func rpUAFilterHasRules(filter map[string]any) bool {
	if filter == nil {
		return false
	}
	if len(rpStringListString(filter["UserAgentfilter"])) > 0 {
		return true
	}
	if len(rpStringListString(filter["UserAgentFilter"])) > 0 {
		return true
	}
	if len(rpStringListString(filter["UserAgentRegex"])) > 0 {
		return true
	}
	return false
}

func fnv32aString(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

func rpPickProxyTargetFast(proxy *rpProxyConfig, clientIP string) (*rpTarget, error) {
	f := proxy.fast
	if f == nil || !f.ready {
		return nil, fmt.Errorf("proxy fast path unavailable")
	}
	if f.poolMode {
		if len(f.pool) == 0 {
			return nil, fmt.Errorf("no available backend nodes")
		}
		if f.poolHash {
			idx := int(fnv32aString(clientIP) % uint32(len(f.pool)))
			return f.pool[idx].target, nil
		}
		c := f.rr.Add(1) - 1
		pos := int(c % uint64(f.poolTotal))
		acc := 0
		for _, n := range f.pool {
			acc += n.weight
			if pos < acc {
				return n.target, nil
			}
		}
		return f.pool[0].target, nil
	}
	if len(f.locations) == 0 {
		return nil, fmt.Errorf("no upstream locations configured")
	}
	if f.target != nil {
		return f.target, nil
	}
	c := f.rr.Add(1) - 1
	return f.locations[int(c%uint64(len(f.locations)))], nil
}

func rpNeedsLegacyProxy(r *http.Request) bool {
	if r.Method == http.MethodConnect {
		return true
	}
	if r.Header.Get("Upgrade") != "" {
		return true
	}
	if len(r.Trailer) > 0 {
		return true
	}
	return false
}

func rpIsHopHeader(k string) bool {
	switch k {
	case "Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return true
	}
	return false
}

// rpNextBridge is a fast per-request bridge token (still unpredictable to
// clients thanks to the process-random prefix, but avoids crypto/rand + base64
// on every proxied request).
var rpBridgePrefix = func() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "lucky-webauth"
	}
	return hex.EncodeToString(b)
}()

var rpBridgeSeq atomic.Uint64

func rpNextBridge() string {
	return rpBridgePrefix + strconv.FormatUint(rpBridgeSeq.Add(1), 36)
}

var rpCopyBufPool = sync.Pool{New: func() any {
	b := make([]byte, 32*1024)
	return &b
}}

func rpConnectionTokens(h http.Header) []string {
	vals := h["Connection"]
	if len(vals) == 0 {
		return nil
	}
	var out []string
	for _, v := range vals {
		for _, token := range strings.Split(v, ",") {
			token = strings.TrimSpace(token)
			if token != "" {
				out = append(out, token)
			}
		}
	}
	return out
}

// rpBuildOutRequest creates the upstream request without cloning the entire
// incoming header map or mutating it. Header values are immutable slices and
// only modified keys get fresh slices.
func (m *reverseproxyManager) rpBuildOutRequest(r *http.Request, proxy *rpProxyConfig, prefix string, target *rpTarget, clientIP string) *http.Request {
	f := proxy.fast
	origH := r.Header
	h := make(http.Header, len(origH)+4)
	for k, vv := range origH {
		if rpIsHopHeader(k) {
			continue
		}
		h[k] = vv
	}
	if connTokens := rpConnectionTokens(origH); len(connTokens) > 0 {
		for _, tok := range connTokens {
			delete(h, rpCanonicalHeaderKey(tok))
		}
	}
	if _, ok := origH["User-Agent"]; !ok {
		h["User-Agent"] = []string{""}
	}
	h["Lucky-Webauth-Internal-Bridge"] = []string{rpNextBridge()}
	if proxy.AddRemoteIP && f.remoteIPKey != "" {
		if existing := h[f.remoteIPKey]; len(existing) > 0 && existing[0] != "" {
			h[f.remoteIPKey] = []string{existing[0] + ", " + clientIP}
		} else {
			h[f.remoteIPKey] = []string{clientIP}
		}
	}
	if proxy.AddProto && f.protoKey != "" {
		if r.TLS != nil {
			h[f.protoKey] = []string{"https"}
		} else {
			h[f.protoKey] = []string{"http"}
		}
	}

	host := r.Host
	if proxy.UseTargetHost {
		host = target.host
	}
	for _, a := range f.headers {
		if a.host {
			if a.hostDel {
				host = ""
			} else {
				host = a.value
			}
			continue
		}
		if a.del {
			delete(h, a.key)
		} else {
			h[a.key] = []string{a.value}
		}
	}

	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	if prefix != "" && prefix != "/" {
		path = rpStripPathPrefix(path, prefix)
	}
	path = rpJoinURLPath(target.path, path)
	query := r.URL.RawQuery
	if target.rawQuery != "" {
		if query == "" {
			query = target.rawQuery
		} else {
			query = target.rawQuery + "&" + query
		}
	}

	out := r.WithContext(r.Context())
	out.URL = &url.URL{Scheme: target.scheme, Host: target.host, Path: path, RawQuery: query}
	out.RequestURI = ""
	out.Host = host
	out.Header = h
	out.Close = false
	out.Body = r.Body
	if out.Body == nil {
		out.Body = http.NoBody
	}
	out.ContentLength = r.ContentLength
	out.TransferEncoding = r.TransferEncoding
	out.TLS = nil
	out.GetBody = nil
	return out
}

// serveProxyFast is the hot path for ordinary HTTP requests: no per-request
// httputil.ReverseProxy construction, no header deep clone, no connection
// churn, direct RoundTrip on the shared compiled transport.
func (m *reverseproxyManager) serveProxyFast(w http.ResponseWriter, r *http.Request, proxy *rpProxyConfig, prefix string, target *rpTarget, clientIP string) (int, int64, error) {
	f := proxy.fast
	out := m.rpBuildOutRequest(r, proxy, prefix, target, clientIP)
	resp, err := f.transport.RoundTrip(out)
	if err != nil {
		return http.StatusBadGateway, 0, err
	}
	defer resp.Body.Close()

	dst := w.Header()
	src := resp.Header
	for k, vv := range src {
		if rpIsHopHeader(k) {
			continue
		}
		dst[k] = vv
	}
	if connTokens := rpConnectionTokens(src); len(connTokens) > 0 {
		for _, tok := range connTokens {
			delete(dst, rpCanonicalHeaderKey(tok))
		}
	}
	if proxy.EnableCrossDomain {
		allow := proxy.CustomCrossDomain
		if allow == "" {
			if origin := r.Header.Get("Origin"); origin != "" {
				allow = origin
			} else {
				allow = "*"
			}
		}
		dst["Access-Control-Allow-Origin"] = []string{allow}
		dst["Access-Control-Allow-Methods"] = []string{f.corsMethods}
		dst["Access-Control-Allow-Headers"] = []string{"*"}
	}
	hasTrailer := len(resp.Trailer) > 0
	if hasTrailer {
		for k := range resp.Trailer {
			dst.Add("Trailer", k)
		}
	}

	w.WriteHeader(resp.StatusCode)

	var writer io.Writer = w
	streaming := resp.ContentLength == -1 && strings.HasPrefix(src.Get("Content-Type"), "text/event-stream")
	if streaming {
		writer = &rpFlushWriter{w: w}
	}
	buf := rpCopyBufPool.Get().(*[]byte)
	n, _ := io.CopyBuffer(writer, resp.Body, *buf)
	rpCopyBufPool.Put(buf)

	if hasTrailer {
		for k, vv := range resp.Trailer {
			dst[http.TrailerPrefix+k] = vv
		}
	}
	return resp.StatusCode, n, nil
}

type rpFlushWriter struct {
	w http.ResponseWriter
}

func (f *rpFlushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

func rpRequestBytesIn(r *http.Request) int64 {
	n := r.ContentLength
	if n < 0 {
		n = 0
	}
	return n + int64(len(r.Method)+len(r.URL.RequestURI())+64)
}
