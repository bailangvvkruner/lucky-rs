package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed data/ftpserver_config.json
var ftpDefaultConfigJSON []byte

type ftpLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type ftpManager struct {
	mu       sync.Mutex
	dir      string
	path     string
	conf     map[string]any
	logs     []ftpLogEntry
	status   bool
	errMsg   string
	ln       net.Listener
	conns    map[net.Conn]struct{}
	stopCh   chan struct{}
	cert     tls.Certificate
	storage  *storageManager
	runID    int
}

func ftpDefaultConf() map[string]any {
	var wrap struct {
		Conf map[string]any `json:"Conf"`
	}
	_ = json.Unmarshal(ftpDefaultConfigJSON, &wrap)
	if wrap.Conf == nil {
		wrap.Conf = map[string]any{}
	}
	return wrap.Conf
}

func newFTPManager(dataDir string, storage *storageManager) *ftpManager {
	m := &ftpManager{
		dir: dataDir, path: filepath.Join(dataDir, "lucky_ftpserver.lkcf"),
		conf: ftpDefaultConf(), conns: map[net.Conn]struct{}{}, storage: storage,
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var wrap struct {
				Conf map[string]any `json:"Conf"`
			}
			if json.Unmarshal(plain, &wrap) == nil && wrap.Conf != nil {
				m.conf = mergeFTPConf(wrap.Conf)
			}
		}
	}
	m.conf = normalizeFTPConf(m.conf)
	if boolFieldM(m.conf, "Enable") {
		m.reloadLocked()
	}
	return m
}

func boolFieldM(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func mergeFTPConf(in map[string]any) map[string]any {
	out := ftpDefaultConf()
	plainVal, hadPlain := in["DisableLISTArgs"]
	for k, v := range in {
		if k == "DisableLISTArgs" {
			continue
		}
		out[k] = v
	}
	if hadPlain {
		out["DisableLISTArgs "] = plainVal
	}
	return out
}

func normalizeFTPMountList(raw any) any {
	arr, ok := raw.([]any)
	if !ok {
		if typed, ok2 := raw.([]map[string]any); ok2 {
			arr = make([]any, len(typed))
			for i := range typed {
				arr[i] = typed[i]
			}
		} else {
			return nil
		}
	}
	if len(arr) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, x := range arr {
		mm, ok := x.(map[string]any)
		if !ok {
			continue
		}
		typ := stringField(mm, "Type")
		if typ == "" {
			typ = "local"
		}
		entry := map[string]any{
			"Type": typ, "Param": stringField(mm, "Param"), "DisplayName": stringField(mm, "DisplayName"),
			"Writable": true, "IsLocalDir": typ == "local", "InvalidMsg": "",
		}
		if v, ok := mm["Writable"]; ok {
			if b, ok := v.(bool); ok {
				entry["Writable"] = b
			}
		}
		// keep any extra fields from frontend (e.g. DisableChangeWriteTable)
		for k, v := range mm {
			switch k {
			case "Type", "Param", "DisplayName", "Writable", "IsLocalDir", "InvalidMsg":
			default:
				entry[k] = v
			}
		}
		if typ == "local" {
			param := stringField(entry, "Param")
			if param != "" {
				if st, err := os.Stat(param); err != nil || !st.IsDir() {
					entry["InvalidMsg"] = "本地路径不可用"
				}
			}
		}
		out = append(out, entry)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeFTPUsers(raw any) any {
	var arr []any
	switch v := raw.(type) {
	case []any:
		arr = v
	case []map[string]any:
		arr = make([]any, len(v))
		for i := range v {
			arr[i] = v[i]
		}
	}
	if len(arr) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, x := range arr {
		um, ok := x.(map[string]any)
		if !ok {
			continue
		}
		readOnly := false
		if v, ok := um["ReadOnly"]; ok {
			if b, ok := v.(bool); ok {
				readOnly = b
			}
		} else if v, ok := um["Modify"]; ok {
			if b, ok := v.(bool); ok {
				readOnly = !b
			}
		}
		user := map[string]any{
			"Username": stringField(um, "Username"),
			"Password": stringField(um, "Password"),
			"Dirs":     stringField(um, "Dirs"),
			"MountList": normalizeFTPMountList(um["MountList"]),
			"ReadOnly": readOnly,
		}
		if v, ok := um["Prefix"]; ok {
			user["Prefix"] = v
		}
		out = append(out, user)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeFTPConf(in map[string]any) map[string]any {
	out := mergeFTPConf(in)
	// Normalize integer fields.
	for _, k := range []string{"Port", "PassivePortStart", "PassivePortEnd", "TLSRequired", "IdleTimeout",
		"ConnectionTimeout", "DefaultTransferType", "ActiveConnectionsCheck", "PasvConnectionsCheck", "ConfVersion"} {
		out[k] = numField(out, k, numField(ftpDefaultConf(), k, 0))
	}
	out["Users"] = normalizeFTPUsers(out["Users"])
	delete(out, "DisableLISTArgs")
	// Booleans stay as-is but ensure defaults exist.
	def := ftpDefaultConf()
	for _, k := range []string{"Enable", "Network", "AutoFireWall", "AdvancedParametersShow", "ActiveTransferPortNon20",
		"DisableMLSD", "DisableMLST", "DisableMFMT", "DisableLISTArgs ", "DisableSite", "DisableActiveMode",
		"DisableSTAT", "DisableSYST", "EnableHASH", "EnableCOMB"} {
		if _, ok := out[k]; !ok {
			out[k] = def[k]
		}
	}
	if stringField(out, "Network") == "" {
		out["Network"] = "tcp"
	}
	return out
}

func (m *ftpManager) saveLocked() error {
	b, _ := json.MarshalIndent(map[string]any{
		"Conf": m.conf,
		"securityConfig": map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
	}, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func (m *ftpManager) logLocked(level, content string) {
	m.logs = append(m.logs, ftpLogEntry{
		LogContent: content, LogTime: time.Now().Format("2006/01/02 15:04:05"), ShowTime: false, Level: level,
	})
	if len(m.logs) > 2000 {
		m.logs = m.logs[len(m.logs)-2000:]
	}
}

func (m *ftpManager) storeItemChanged(action, key string) {
	m.mu.Lock()
	m.logLocked("info", fmt.Sprintf("FTP storeItemChangeCallback[%s][%s]", action, key))
	m.mu.Unlock()
}

func (m *ftpManager) stopLocked() {
	wasRunning := m.status || m.ln != nil
	if m.stopCh != nil {
		close(m.stopCh)
		m.stopCh = nil
	}
	if m.ln != nil {
		_ = m.ln.Close()
		m.ln = nil
	}
	for c := range m.conns {
		_ = c.Close()
	}
	m.conns = map[net.Conn]struct{}{}
	m.status = false
	if wasRunning {
		port := numField(m.conf, "Port", 12121)
		network := stringField(m.conf, "Network")
		if network == "" {
			network = "tcp"
		}
		m.logLocked("info", fmt.Sprintf("FtpServiceDisabled [%s][:%d]", network, port))
	}
}

func (m *ftpManager) getCertLocked() (tls.Certificate, error) {
	if len(m.cert.Certificate) > 0 {
		return m.cert, nil
	}
	cert, err := generateSelfSignedCert()
	if err != nil {
		return tls.Certificate{}, err
	}
	m.cert = cert
	return cert, nil
}

func (m *ftpManager) reloadLocked() {
	m.stopLocked()
	m.errMsg = ""
	if !boolFieldM(m.conf, "Enable") {
		return
	}
	network := stringField(m.conf, "Network")
	if network == "" {
		network = "tcp"
	}
	port := numField(m.conf, "Port", 12121)
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		m.status = false
		m.errMsg = err.Error()
		m.logLocked("error", err.Error())
		return
	}
	m.ln = ln
	m.status = true
	m.errMsg = ""
	m.logLocked("info", fmt.Sprintf("ListeningAddress %s", ln.Addr().String()))
	m.logLocked("info", fmt.Sprintf("FtpServiceEnabled [%s][:%d]", network, port))
	stopCh := make(chan struct{})
	m.stopCh = stopCh
	m.runID++
	go m.acceptLoop(ln, stopCh)
}

func (m *ftpManager) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		m.mu.Lock()
		select {
		case <-stopCh:
			m.mu.Unlock()
			_ = c.Close()
			return
		default:
		}
		m.conns[c] = struct{}{}
		remote := c.RemoteAddr().String()
		m.logLocked("info", "ClientConnected "+remote)
		m.mu.Unlock()
		go m.serveConn(c, remote)
	}
}

func (m *ftpManager) serveConn(c net.Conn, remote string) {
	defer func() {
		_ = c.Close()
		m.mu.Lock()
		delete(m.conns, c)
		m.logLocked("info", "ClientDisconnected "+remote)
		m.mu.Unlock()
	}()
	m.mu.Lock()
	// full deep copy of users/mounts so reload doesn't mutate active session
	raw, _ := json.Marshal(m.conf)
	var copied map[string]any
	_ = json.Unmarshal(raw, &copied)
	cfg := mergeFTPConf(copied)
	cert, certErr := m.getCertLocked()
	m.mu.Unlock()

	s := &ftpSession{m: m, conn: c, remote: remote, cfg: cfg, cwd: "/", transferType: "binary", logID: remote}
	if numField(cfg, "DefaultTransferType", 1) == 0 {
		s.transferType = "ascii"
	}
	tlsRequired := numField(cfg, "TLSRequired", 0)
	if tlsRequired == 2 {
		if certErr != nil {
			return
		}
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		_ = tc.SetDeadline(time.Now().Add(15 * time.Second))
		if err := tc.Handshake(); err != nil {
			return
		}
		_ = tc.SetDeadline(time.Time{})
		s.conn = tc
		s.tlsOn = true
	}
	s.r = bufio.NewReader(s.conn)
	s.w = bufio.NewWriter(s.conn)
	if la, ok := c.LocalAddr().(*net.TCPAddr); ok && la.IP != nil && la.IP.To4() != nil {
		s.localIP = la.IP.To4().String()
	} else {
		s.localIP = "127.0.0.1"
	}
	s.reply(220, "ftpserver")
	s.loop()
}

func (m *ftpManager) handle(w http.ResponseWriter, r *http.Request, p string) {
	switch p {
	case "/api/ftpserver/configure":
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			conf := normalizeFTPConf(m.conf)
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"configure": conf, "ret": 0})
		case http.MethodPut, http.MethodPost:
			body, err := readBodyMap(r)
			if err != nil {
				writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
				return
			}
			conf := normalizeFTPConf(body)
			if numField(conf, "PassivePortStart", 0) > numField(conf, "PassivePortEnd", 0) {
				writeJSON(w, 200, map[string]any{"msg": "PassiveModeStartPortCannotBeGreaterThanEndPort", "ret": 2})
				return
			}
			m.mu.Lock()
			m.conf = conf
			_ = m.saveLocked()
			m.reloadLocked()
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
	case "/api/ftpserver/status":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.mu.Lock()
		resp := map[string]any{"errMsg": m.errMsg, "ret": 0, "status": m.status}
		m.mu.Unlock()
		writeJSON(w, 200, resp)
	case "/api/ftpserver/logs":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		if pageSize < 1 {
			pageSize = 10
		}
		m.mu.Lock()
		all := append([]ftpLogEntry(nil), m.logs...)
		m.mu.Unlock()
		total := len(all)
		var logs any
		if total > 0 {
			for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
				all[i], all[j] = all[j], all[i]
			}
			start := (page - 1) * pageSize
			if start > total {
				start = total
			}
			end := start + pageSize
			if end > total {
				end = total
			}
			if end > start {
				logs = all[start:end]
			}
		}
		writeJSON(w, 200, map[string]any{"logs": logs, "page": page, "pageSize": pageSize, "ret": 0, "total": total})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

// ---- FTP protocol session ----

type ftpMountInfo struct {
	Name        string
	LocalPath   string
	Writable    bool
	DisplayName string
}

type ftpSession struct {
	m           *ftpManager
	conn        net.Conn
	r           *bufio.Reader
	w           *bufio.Writer
	remote      string
	localIP     string
	cfg         map[string]any
	tlsOn       bool
	tlsProtP    bool
	user        map[string]any
	username    string
	pendingUser string
	mounts      []ftpMountInfo
	cwd         string
	transferType string
	epsv        bool
	pasvLn      net.Listener
	activeAddr  string
	renameFrom  string
	rest        int64
	logID       string
}

func (s *ftpSession) reply(code int, msg string) {
	fmt.Fprintf(s.w, "%d %s\r\n", code, msg)
	_ = s.w.Flush()
}

func (s *ftpSession) replyLines(code int, header string, lines []string, footer string) {
	fmt.Fprintf(s.w, "%d-%s\r\n", code, header)
	for _, l := range lines {
		fmt.Fprintf(s.w, " %s\r\n", l)
	}
	fmt.Fprintf(s.w, "%d %s\r\n", code, footer)
	_ = s.w.Flush()
}

func (s *ftpSession) log(level, content string) {
	s.m.mu.Lock()
	s.m.logLocked(level, content)
	s.m.mu.Unlock()
}

func (s *ftpSession) loop() {
	idle := numField(s.cfg, "IdleTimeout", 1800)
	if idle <= 0 {
		idle = 1800
	}
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(time.Duration(idle) * time.Second))
		line, err := s.r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		cmd := line
		arg := ""
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			cmd = line[:i]
			arg = strings.TrimLeft(line[i+1:], " \t")
		}
		up := strings.ToUpper(cmd)
		switch up {
		case "USER":
			s.pendingUser = arg
			s.reply(331, "OK")
		case "PASS":
			s.handlePASS(arg)
		case "QUIT":
			s.reply(221, "Goodbye")
			s.cleanup()
			return
		case "NOOP":
			s.reply(200, "OK")
		case "SYST":
			if boolFieldM(s.cfg, "DisableSYST") {
				s.reply(502, "Command not implemented")
			} else {
				s.reply(215, "UNIX Type: L8")
			}
		case "FEAT":
			s.handleFEAT()
		case "OPTS":
			s.handleOPTS(arg)
		case "CLNT":
			s.reply(200, "OK")
		case "AUTH":
			s.handleAUTH(arg)
		case "PBSZ":
			s.reply(200, "PBSZ=0")
		case "PROT":
			if strings.EqualFold(arg, "P") {
				if !s.tlsOn {
					s.reply(503, "PBSZ required")
				} else {
					s.tlsProtP = true
					s.reply(200, "Protection set to Private")
				}
			} else {
				s.tlsProtP = false
				s.reply(200, "Protection set to Clear")
			}
		case "TYPE":
			s.handleTYPE(arg)
		case "MODE":
			if strings.EqualFold(arg, "S") {
				s.reply(200, "Mode set to S")
			} else {
				s.reply(504, "Mode not implemented")
			}
		case "STRU":
			if strings.EqualFold(arg, "F") {
				s.reply(200, "Structure set to F")
			} else {
				s.reply(504, "Structure not implemented")
			}
		case "PWD", "XPWD":
			s.reply(257, fmt.Sprintf("\"%s\" is the current directory", s.cwd))
		case "CWD", "XCWD":
			s.handleCWD(arg)
		case "CDUP", "XCUP":
			s.handleCWD("..")
		case "PASV":
			s.handlePASV(false)
		case "EPSV":
			s.handlePASV(true)
		case "PORT":
			s.handlePORT(arg)
		case "EPRT":
			s.handleEPRT(arg)
		case "LIST":
			s.handleLIST(arg, "list")
		case "NLST":
			s.handleLIST(arg, "nlst")
		case "MLSD":
			s.handleMLSD(arg)
		case "MLST":
			s.handleMLST(arg)
		case "SIZE":
			s.handleSIZE(arg)
		case "MDTM":
			s.handleMDTM(arg)
		case "MFMT":
			s.handleMFMT(arg)
		case "REST":
			n, err := strconv.ParseInt(strings.TrimSpace(arg), 10, 64)
			if err != nil || n < 0 {
				s.reply(501, "Invalid REST parameter")
			} else {
				s.rest = n
				s.reply(350, fmt.Sprintf("Restarting at %d. Send STORE or RETRIEVE to initiate transfer", n))
			}
		case "RETR":
			s.handleRETR(arg)
		case "STOR":
			s.handleSTOR(arg, false)
		case "APPE":
			s.handleSTOR(arg, true)
		case "DELE":
			s.handleDELE(arg)
		case "MKD", "XMKD":
			s.handleMKD(arg)
		case "RMD", "XRMD":
			s.handleRMD(arg)
		case "RNFR":
			s.handleRNFR(arg)
		case "RNTO":
			s.handleRNTO(arg)
		case "STAT":
			s.handleSTAT(arg)
		case "SITE":
			s.handleSITE(arg)
		case "HASH":
			s.handleHASH(arg)
		case "HELP":
			s.reply(214, "The following commands are recognized.")
		case "ALLO", "ACCT":
			s.reply(202, "Command not implemented, superfluous at this site.")
		case "ABOR":
			s.reply(226, "Close")
		default:
			s.log("info", fmt.Sprintf("Unknown command %q", cmd))
			s.reply(500, fmt.Sprintf("Unknown command %q", cmd))
		}
	}
}

func (s *ftpSession) cleanup() {
	if s.pasvLn != nil {
		_ = s.pasvLn.Close()
		s.pasvLn = nil
	}
}

func (s *ftpSession) handlePASS(arg string) {
	tlsReq := numField(s.cfg, "TLSRequired", 0)
	if tlsReq == 1 && !s.tlsOn {
		s.reply(534, "Policy requires SSL")
		return
	}
	if s.pendingUser == "" {
		s.reply(503, "Login with USER first")
		return
	}
	users, _ := s.cfg["Users"].([]any)
	var found map[string]any
	for _, x := range users {
		um, ok := x.(map[string]any)
		if !ok {
			continue
		}
		if stringField(um, "Username") == s.pendingUser {
			found = um
			break
		}
	}
	if found == nil {
		s.reply(530, "Permission denied")
		return
	}
	expected := stringField(found, "Password")
	if s.pendingUser != "anonymous" && arg != expected {
		s.reply(530, "Permission denied")
		return
	}
	s.user = found
	s.username = s.pendingUser
	s.cwd = "/"
	s.resolveMounts(found)
	s.reply(230, "Password ok, continue")
}

func (s *ftpSession) resolveMounts(user map[string]any) {
	readOnly := boolFieldM(user, "ReadOnly")
	if v, ok := user["Modify"]; ok {
		if b, ok := v.(bool); ok && !b {
			readOnly = true
		}
	}
	ml, _ := user["MountList"].([]any)
	s.mounts = nil
	for _, x := range ml {
		mm, ok := x.(map[string]any)
		if !ok {
			continue
		}
		typ := stringField(mm, "Type")
		if typ == "" {
			typ = "local"
		}
		param := stringField(mm, "Param")
		var localPath string
		switch typ {
		case "local":
			localPath = param
		case "store":
			if s.m.storage != nil {
				if it := s.m.storage.getItemByKey(param); it != nil && stringField(it, "Type") == "local" {
					if p, ok := it["Params"].(map[string]any); ok {
						localPath = stringField(p, "LocalPath")
					}
				}
			}
		default:
			continue
		}
		if localPath == "" {
			continue
		}
		st, err := os.Stat(localPath)
		if err != nil || !st.IsDir() {
			continue
		}
		writable := true
		if v, ok := mm["Writable"]; ok {
			if b, ok := v.(bool); ok {
				writable = b
			}
		}
		if readOnly {
			writable = false
		}
		display := stringField(mm, "DisplayName")
		name := strings.Trim(display, "/")
		if name == "" {
			name = filepath.Base(localPath)
		}
		s.mounts = append(s.mounts, ftpMountInfo{Name: name, LocalPath: localPath, Writable: writable, DisplayName: display})
	}
}

func (s *ftpSession) handleFEAT() {
	lines := []string{"CLNT", "UTF8", "SIZE", "MDTM", "REST STREAM", "EPRT", "EPSV"}
	if !boolFieldM(s.cfg, "DisableMFMT") {
		lines = append(lines, "MFMT")
	}
	if !boolFieldM(s.cfg, "DisableMLST") {
		lines = append(lines, "MLST")
	}
	if !boolFieldM(s.cfg, "DisableMLSD") {
		lines = append(lines, "MLSD")
	}
	if boolFieldM(s.cfg, "EnableHASH") {
		lines = append(lines, "HASH")
	}
	if numField(s.cfg, "TLSRequired", 0) != 2 {
		lines = append(lines, "AUTH TLS", "PBSZ", "PROT")
	}
	s.replyLines(211, " These are my features", lines, "end")
}

func (s *ftpSession) handleOPTS(arg string) {
	up := strings.ToUpper(strings.TrimSpace(arg))
	if strings.HasPrefix(up, "UTF8") {
		s.reply(200, "Always in UTF8 mode")
		return
	}
	s.reply(200, "OK")
}

func (s *ftpSession) handleAUTH(arg string) {
	if !strings.EqualFold(strings.TrimSpace(arg), "TLS") && !strings.EqualFold(strings.TrimSpace(arg), "SSL") {
		s.reply(504, "Unsupported auth type")
		return
	}
	if s.tlsOn {
		s.reply(503, "Already using TLS")
		return
	}
	if numField(s.cfg, "TLSRequired", 0) == 2 {
		s.reply(503, "Implicit TLS mode")
		return
	}
	s.m.mu.Lock()
	cert, err := s.m.getCertLocked()
	s.m.mu.Unlock()
	if err != nil {
		s.reply(431, "TLS unavailable")
		return
	}
	s.reply(234, "Proceed with negotiation")
	_ = s.conn.SetDeadline(time.Now().Add(15 * time.Second))
	tc := tls.Server(s.conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		_ = s.conn.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{})
	s.conn = tc
	s.r = bufio.NewReader(tc)
	s.w = bufio.NewWriter(tc)
	s.tlsOn = true
}

func (s *ftpSession) handleTYPE(arg string) {
	switch strings.ToUpper(strings.TrimSpace(arg)) {
	case "I", "L 8", "L8":
		s.transferType = "binary"
		s.reply(200, "Type set to binary")
	case "A", "A N":
		s.transferType = "ascii"
		s.reply(200, "Type set to ASCII")
	default:
		s.reply(504, "Type not implemented")
	}
}

func (s *ftpSession) cleanVirtual(p string) string {
	if p == "" {
		return s.cwd
	}
	if strings.HasPrefix(p, "/") {
		c := path.Clean(p)
		if !strings.HasPrefix(c, "/") {
			c = "/" + c
		}
		return c
	}
	c := path.Clean(path.Join(s.cwd, p))
	if !strings.HasPrefix(c, "/") {
		c = "/" + c
	}
	return c
}

func (s *ftpSession) findMount(name string) *ftpMountInfo {
	for i := range s.mounts {
		if s.mounts[i].Name == name {
			return &s.mounts[i]
		}
	}
	for i := range s.mounts {
		if strings.EqualFold(s.mounts[i].Name, name) {
			return &s.mounts[i]
		}
	}
	return nil
}

// resolvePath maps virtual path to local filesystem path.
// Returns mount=nil for multi-mount virtual root (isVirtualRoot=true).
func (s *ftpSession) resolvePath(vp string) (localPath string, mount *ftpMountInfo, isVirtualRoot bool, err error) {
	vp = s.cleanVirtual(vp)
	if len(s.mounts) == 0 {
		if vp == "/" {
			return "", nil, true, nil
		}
		return "", nil, false, os.ErrNotExist
	}
	if len(s.mounts) == 1 {
		m := &s.mounts[0]
		rel := strings.TrimPrefix(vp, "/")
		local := m.LocalPath
		if rel != "" {
			local = filepath.Join(m.LocalPath, filepath.FromSlash(rel))
		}
		return local, m, false, nil
	}
	if vp == "/" {
		return "", nil, true, nil
	}
	trimmed := strings.TrimPrefix(vp, "/")
	parts := strings.SplitN(trimmed, "/", 2)
	m := s.findMount(parts[0])
	if m == nil {
		return "", nil, false, os.ErrNotExist
	}
	local := m.LocalPath
	if len(parts) == 2 && parts[1] != "" {
		local = filepath.Join(m.LocalPath, filepath.FromSlash(parts[1]))
	}
	return local, m, false, nil
}

func (s *ftpSession) handleCWD(arg string) {
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, _, isVirtual, err := s.resolvePath(target)
	if err != nil {
		s.reply(550, "CD issue: "+err.Error())
		return
	}
	if isVirtual {
		s.cwd = "/"
		s.reply(250, "CD worked on /")
		return
	}
	st, err := os.Stat(local)
	if err != nil {
		s.reply(550, "CD issue: "+err.Error())
		return
	}
	if !st.IsDir() {
		s.reply(550, "CD issue: not a directory")
		return
	}
	s.cwd = target
	s.reply(250, "CD worked on "+target)
}

func (s *ftpSession) handlePASV(extended bool) {
	s.cleanup()
	s.activeAddr = ""
	start := numField(s.cfg, "PassivePortStart", 0)
	end := numField(s.cfg, "PassivePortEnd", 0)
	var ln net.Listener
	var err error
	if start > 0 && end >= start && end-start < 2000 {
		for p := start; p <= end; p++ {
			ln, err = net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", p))
			if err == nil {
				break
			}
		}
	}
	if ln == nil {
		ln, err = net.Listen("tcp4", "0.0.0.0:0")
	}
	if err != nil {
		s.reply(425, "Can't open passive connection")
		return
	}
	s.pasvLn = ln
	port := ln.Addr().(*net.TCPAddr).Port
	if extended {
		s.epsv = true
		s.reply(229, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", port))
		return
	}
	s.epsv = false
	ip := net.ParseIP(s.localIP).To4()
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1).To4()
	}
	s.reply(227, fmt.Sprintf("Entering Passive Mode (%d,%d,%d,%d,%d,%d)", ip[0], ip[1], ip[2], ip[3], port/256, port%256))
}

func (s *ftpSession) handlePORT(arg string) {
	if boolFieldM(s.cfg, "DisableActiveMode") {
		s.reply(502, "Active mode disabled")
		return
	}
	parts := strings.Split(strings.TrimSpace(arg), ",")
	if len(parts) != 6 {
		s.reply(501, "Invalid PORT")
		return
	}
	nums := make([]int, 6)
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 || n > 255 {
			s.reply(501, "Invalid PORT")
			return
		}
		nums[i] = n
	}
	host := fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3])
	port := nums[4]*256 + nums[5]
	s.cleanup()
	s.epsv = false
	s.activeAddr = net.JoinHostPort(host, strconv.Itoa(port))
	s.reply(200, "PORT command successful")
}

func (s *ftpSession) handleEPRT(arg string) {
	if boolFieldM(s.cfg, "DisableActiveMode") {
		s.reply(502, "Active mode disabled")
		return
	}
	arg = strings.TrimSpace(arg)
	if arg == "" {
		s.reply(501, "Invalid EPRT")
		return
	}
	delim := arg[0:1]
	parts := strings.Split(arg, delim)
	if len(parts) < 4 {
		s.reply(501, "Invalid EPRT")
		return
	}
	proto := parts[1]
	host := parts[2]
	port, err := strconv.Atoi(parts[3])
	if err != nil || port < 1 || port > 65535 || (proto != "1" && proto != "2") {
		s.reply(501, "Invalid EPRT")
		return
	}
	s.cleanup()
	s.epsv = false
	s.activeAddr = net.JoinHostPort(host, strconv.Itoa(port))
	s.reply(200, "EPRT command successful")
}

func (s *ftpSession) hasDataTarget() bool {
	return s.pasvLn != nil || s.activeAddr != ""
}

func (s *ftpSession) openData() (net.Conn, error) {
	timeout := numField(s.cfg, "ConnectionTimeout", 15)
	if timeout <= 0 {
		timeout = 15
	}
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	var conn net.Conn
	var err error
	if s.pasvLn != nil {
		ln := s.pasvLn
		s.pasvLn = nil
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(deadline)
		}
		conn, err = ln.Accept()
		_ = ln.Close()
		if err != nil {
			return nil, err
		}
		if numField(s.cfg, "PasvConnectionsCheck", 0) == 0 {
			if !sameIP(conn.RemoteAddr(), s.conn.RemoteAddr()) {
				_ = conn.Close()
				return nil, fmt.Errorf("data connection IP mismatch")
			}
		}
	} else if s.activeAddr != "" {
		if numField(s.cfg, "ActiveConnectionsCheck", 0) == 0 {
			h, _, e := net.SplitHostPort(s.activeAddr)
			if e == nil && !sameIPHost(h, s.conn.RemoteAddr()) {
				s.activeAddr = ""
				return nil, fmt.Errorf("data connection IP mismatch")
			}
		}
		d := net.Dialer{Timeout: time.Duration(timeout) * time.Second}
		conn, err = d.Dial("tcp", s.activeAddr)
		s.activeAddr = ""
		if err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("no transfer connection")
	}
	if s.tlsOn && s.tlsProtP {
		s.m.mu.Lock()
		cert, cerr := s.m.getCertLocked()
		s.m.mu.Unlock()
		if cerr != nil {
			_ = conn.Close()
			return nil, cerr
		}
		tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		_ = tc.SetDeadline(deadline)
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = tc.SetDeadline(time.Time{})
		conn = tc
	}
	return conn, nil
}

func sameIP(a, b net.Addr) bool {
	ha, _, ea := net.SplitHostPort(a.String())
	_, _, eb := net.SplitHostPort(b.String())
	if ea != nil || eb != nil {
		return true
	}
	return sameIPHost(ha, b)
}

func sameIPHost(host string, b net.Addr) bool {
	hb, _, eb := net.SplitHostPort(b.String())
	if eb != nil {
		return true
	}
	ia := net.ParseIP(strings.Trim(host, "[]"))
	ib := net.ParseIP(strings.Trim(hb, "[]"))
	if ia == nil || ib == nil {
		return false
	}
	return ia.Equal(ib)
}

func (s *ftpSession) handleLIST(arg, kind string) {
	// Parse optional flags and path.
	tokens := strings.Fields(arg)
	targetArg := ""
	for _, t := range tokens {
		if strings.HasPrefix(t, "-") {
			if boolFieldM(s.cfg, "DisableLISTArgs") || boolFieldM(s.cfg, "DisableLISTArgs ") {
				s.reply(502, "Command not implemented")
				return
			}
			continue
		}
		targetArg = t
	}
	target := s.cleanVirtual(targetArg)
	if !s.hasDataTarget() {
		s.reply(550, "unable to open transfer: no transfer connection")
		return
	}
	local, mount, isVirtual, err := s.resolvePath(target)
	if err != nil {
		s.reply(550, "LIST issue: "+err.Error())
		return
	}
	var data []byte
	if isVirtual {
		entries := s.virtualRootEntries()
		data = []byte(formatFTPList(entries, kind))
	} else {
		st, err := os.Stat(local)
		if err != nil {
			s.reply(550, "LIST issue: "+err.Error())
			return
		}
		if !st.IsDir() {
			entries := []ftpListEntry{{Name: filepath.Base(local), IsDir: false, Size: st.Size(), ModTime: st.ModTime(), Mode: st.Mode()}}
			data = []byte(formatFTPList(entries, kind))
		} else {
			dirEntries, err := os.ReadDir(local)
			if err != nil {
				s.reply(550, "LIST issue: "+err.Error())
				return
			}
			entries := []ftpListEntry{}
			for _, de := range dirEntries {
				info, ierr := de.Info()
				if ierr != nil {
					continue
				}
				entries = append(entries, ftpListEntry{Name: de.Name(), IsDir: de.IsDir(), Size: info.Size(), ModTime: info.ModTime(), Mode: info.Mode()})
			}
			sort.SliceStable(entries, func(i, j int) bool {
				if entries[i].IsDir != entries[j].IsDir {
					return entries[i].IsDir
				}
				return entries[i].Name < entries[j].Name
			})
			data = []byte(formatFTPList(entries, kind))
		}
	}
	_ = mount
	s.reply(150, "Using transfer connection")
	dc, err := s.openData()
	if err != nil {
		s.reply(550, "unable to open transfer: "+err.Error())
		return
	}
	_, _ = dc.Write(data)
	_ = dc.Close()
	s.reply(226, "Closing transfer connection")
}

type ftpListEntry struct {
	Name    string
	IsDir   bool
	Size    int64
	ModTime time.Time
	Mode    os.FileMode
}

func (s *ftpSession) virtualRootEntries() []ftpListEntry {
	out := make([]ftpListEntry, 0, len(s.mounts))
	now := time.Now()
	for _, m := range s.mounts {
		out = append(out, ftpListEntry{Name: m.Name, IsDir: true, Size: 4096, ModTime: now, Mode: os.ModeDir | 0o755})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func formatFTPList(entries []ftpListEntry, kind string) string {
	var b strings.Builder
	for _, e := range entries {
		if kind == "nlst" {
			b.WriteString(e.Name)
			b.WriteString("\r\n")
			continue
		}
		perm := "-rw-r--r--"
		if e.IsDir {
			perm = "drwxr-xr-x"
		}
		date := formatFTPDate(e.ModTime)
		fmt.Fprintf(&b, "%s 1 ftp ftp %12d %s %s\r\n", perm, e.Size, date, e.Name)
	}
	return b.String()
}

func formatFTPDate(t time.Time) string {
	now := time.Now()
	lt := t.Local()
	if now.Sub(lt) < 180*24*time.Hour && lt.Before(now.Add(24*time.Hour)) {
		return lt.Format("Jan _2 15:04")
	}
	return lt.Format("Jan _2  2006")
}

func (s *ftpSession) handleMLSD(arg string) {
	if boolFieldM(s.cfg, "DisableMLSD") {
		s.reply(502, "Command not implemented")
		return
	}
	if !s.hasDataTarget() {
		s.reply(550, "unable to open transfer: no transfer connection")
		return
	}
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, _, isVirtual, err := s.resolvePath(target)
	if err != nil {
		s.reply(550, "MLSD issue: "+err.Error())
		return
	}
	var b strings.Builder
	if isVirtual {
		for _, e := range s.virtualRootEntries() {
			fmt.Fprintf(&b, "type=dir;size=4096;modify=%s; %s\r\n", e.ModTime.UTC().Format("20060102150405"), e.Name)
		}
	} else {
		st, err := os.Stat(local)
		if err != nil {
			s.reply(550, "MLSD issue: "+err.Error())
			return
		}
		if !st.IsDir() {
			s.reply(550, "MLSD issue: not a directory")
			return
		}
		des, err := os.ReadDir(local)
		if err != nil {
			s.reply(550, "MLSD issue: "+err.Error())
			return
		}
		type ent struct {
			name string
			dir  bool
			size int64
			mod  time.Time
		}
		list := []ent{}
		for _, de := range des {
			info, ierr := de.Info()
			if ierr != nil {
				continue
			}
			list = append(list, ent{de.Name(), de.IsDir(), info.Size(), info.ModTime()})
		}
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].dir != list[j].dir {
				return list[i].dir
			}
			return list[i].name < list[j].name
		})
		for _, e := range list {
			typ := "file"
			if e.dir {
				typ = "dir"
			}
			fmt.Fprintf(&b, "type=%s;size=%d;modify=%s; %s\r\n", typ, e.size, e.mod.UTC().Format("20060102150405"), e.name)
		}
	}
	s.reply(150, "Using transfer connection")
	dc, err := s.openData()
	if err != nil {
		s.reply(550, "unable to open transfer: "+err.Error())
		return
	}
	_, _ = io.WriteString(dc, b.String())
	_ = dc.Close()
	s.reply(226, "Closing transfer connection")
}

func (s *ftpSession) handleMLST(arg string) {
	if boolFieldM(s.cfg, "DisableMLST") {
		s.reply(502, "Command not implemented")
		return
	}
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, _, isVirtual, err := s.resolvePath(target)
	if err != nil {
		s.reply(550, "MLST issue: "+err.Error())
		return
	}
	typ := "file"
	size := int64(0)
	mod := time.Now()
	if isVirtual {
		typ = "dir"
	} else {
		st, err := os.Stat(local)
		if err != nil {
			s.reply(550, "MLST issue: "+err.Error())
			return
		}
		if st.IsDir() {
			typ = "dir"
		}
		size = st.Size()
		mod = st.ModTime()
	}
	fmt.Fprintf(s.w, "250-Listing %s\r\n type=%s;size=%d;modify=%s; %s\r\n250 End\r\n", target, typ, size, mod.UTC().Format("20060102150405"), target)
	_ = s.w.Flush()
}

func (s *ftpSession) handleSIZE(arg string) {
	local, _, isVirtual, err := s.resolvePath(strings.TrimSpace(arg))
	if err != nil || isVirtual {
		s.reply(550, "Could not get file size")
		return
	}
	st, err := os.Stat(local)
	if err != nil || !st.Mode().IsRegular() {
		s.reply(550, "Could not get file size")
		return
	}
	s.reply(213, strconv.FormatInt(st.Size(), 10))
}

func (s *ftpSession) handleMDTM(arg string) {
	local, _, isVirtual, err := s.resolvePath(strings.TrimSpace(arg))
	if err != nil || isVirtual {
		s.reply(550, "Could not get file modification time")
		return
	}
	st, err := os.Stat(local)
	if err != nil {
		s.reply(550, "Could not get file modification time")
		return
	}
	s.reply(213, st.ModTime().UTC().Format("20060102150405"))
}

func (s *ftpSession) handleMFMT(arg string) {
	if boolFieldM(s.cfg, "DisableMFMT") {
		s.reply(502, "Command not implemented")
		return
	}
	parts := strings.SplitN(strings.TrimSpace(arg), " ", 2)
	if len(parts) != 2 {
		s.reply(501, "Invalid MFMT")
		return
	}
	t, err := time.Parse("20060102150405", parts[0])
	if err != nil {
		s.reply(501, "Invalid time")
		return
	}
	target := s.cleanVirtual(strings.TrimSpace(parts[1]))
	local, mount, isVirtual, err := s.resolvePath(target)
	if err != nil || isVirtual {
		s.reply(550, "Could not modify time")
		return
	}
	if mount == nil || !mount.Writable {
		s.reply(550, "Could not access file: operation not permitted")
		return
	}
	if err := os.Chtimes(local, t, t); err != nil {
		s.reply(550, err.Error())
		return
	}
	s.reply(213, fmt.Sprintf("Modify=%s; %s", parts[0], target))
}

func (s *ftpSession) handleRETR(arg string) {
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, _, isVirtual, err := s.resolvePath(target)
	if err != nil || isVirtual {
		s.reply(550, "Could not access file")
		return
	}
	f, err := os.Open(local)
	if err != nil {
		s.reply(550, "Could not access file: "+err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		s.reply(550, "Could not access file: is a directory")
		return
	}
	rest := s.rest
	s.rest = 0
	if rest > 0 {
		if _, err := f.Seek(rest, io.SeekStart); err != nil {
			s.reply(550, "Could not access file: "+err.Error())
			return
		}
	}
	if !s.hasDataTarget() {
		s.reply(550, "unable to open transfer: no transfer connection")
		return
	}
	s.reply(150, "Using transfer connection")
	dc, err := s.openData()
	if err != nil {
		s.reply(550, "unable to open transfer: "+err.Error())
		return
	}
	n, copyErr := io.Copy(dc, f)
	_ = dc.Close()
	if copyErr != nil {
		s.reply(426, "Transfer aborted: "+copyErr.Error())
		return
	}
	s.reply(226, "Closing transfer connection")
	s.log("info", fmt.Sprintf("StreamReplicationCompleted [%d B] %s", n, s.remote))
}

func (s *ftpSession) handleSTOR(arg string, appendMode bool) {
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, mount, isVirtual, err := s.resolvePath(target)
	if err != nil || isVirtual {
		s.reply(550, "Could not access file")
		return
	}
	if mount == nil || !mount.Writable {
		s.reply(550, "Could not access file: operation not permitted")
		return
	}
	flag := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if appendMode {
		flag = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	f, err := os.OpenFile(local, flag, 0o644)
	if err != nil {
		s.reply(550, "Could not access file: "+err.Error())
		return
	}
	rest := s.rest
	s.rest = 0
	if rest > 0 && !appendMode {
		if _, err := f.Seek(rest, io.SeekStart); err != nil {
			_ = f.Close()
			s.reply(550, "Could not access file: "+err.Error())
			return
		}
	}
	if !s.hasDataTarget() {
		_ = f.Close()
		s.reply(550, "unable to open transfer: no transfer connection")
		return
	}
	s.reply(150, "Using transfer connection")
	dc, err := s.openData()
	if err != nil {
		_ = f.Close()
		s.reply(550, "unable to open transfer: "+err.Error())
		return
	}
	n, copyErr := io.Copy(f, dc)
	_ = dc.Close()
	closeErr := f.Close()
	if copyErr != nil {
		s.reply(426, "Transfer aborted: "+copyErr.Error())
		return
	}
	if closeErr != nil {
		s.reply(550, "Could not access file: "+closeErr.Error())
		return
	}
	s.reply(226, "Closing transfer connection")
	s.log("info", fmt.Sprintf("StreamReplicationCompleted [%d B] %s", n, s.remote))
}

func (s *ftpSession) handleDELE(arg string) {
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, mount, isVirtual, err := s.resolvePath(target)
	if err != nil || isVirtual {
		s.reply(550, "Could not access file")
		return
	}
	if mount == nil || !mount.Writable {
		s.reply(550, "Could not access file: operation not permitted")
		return
	}
	if err := os.Remove(local); err != nil {
		s.reply(550, "Could not delete file: "+err.Error())
		return
	}
	s.reply(250, "Delete operation successful")
}

func (s *ftpSession) handleMKD(arg string) {
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, mount, isVirtual, err := s.resolvePath(target)
	if err != nil || isVirtual {
		s.reply(550, "Could not create directory")
		return
	}
	if mount == nil || !mount.Writable {
		s.reply(550, "Could not access file: operation not permitted")
		return
	}
	if err := os.Mkdir(local, 0o755); err != nil {
		s.reply(550, "Could not create directory: "+err.Error())
		return
	}
	s.reply(257, fmt.Sprintf("\"%s\" created", target))
}

func (s *ftpSession) handleRMD(arg string) {
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, mount, isVirtual, err := s.resolvePath(target)
	if err != nil || isVirtual {
		s.reply(550, "Could not remove directory")
		return
	}
	if mount == nil || !mount.Writable {
		s.reply(550, "Could not access file: operation not permitted")
		return
	}
	if err := os.Remove(local); err != nil {
		s.reply(550, "Could not remove directory: "+err.Error())
		return
	}
	s.reply(250, "Remove directory operation successful")
}

func (s *ftpSession) handleRNFR(arg string) {
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, mount, isVirtual, err := s.resolvePath(target)
	if err != nil || isVirtual {
		s.reply(550, "Could not access file")
		return
	}
	if mount == nil || !mount.Writable {
		s.reply(550, "Could not access file: operation not permitted")
		return
	}
	if _, err := os.Stat(local); err != nil {
		s.reply(550, "Could not access file: "+err.Error())
		return
	}
	s.renameFrom = target
	s.reply(350, "Ready for RNTO")
}

func (s *ftpSession) handleRNTO(arg string) {
	if s.renameFrom == "" {
		s.reply(503, "RNFR required first")
		return
	}
	from := s.renameFrom
	s.renameFrom = ""
	target := s.cleanVirtual(strings.TrimSpace(arg))
	localFrom, mountFrom, isVirtualFrom, err := s.resolvePath(from)
	if err != nil || isVirtualFrom {
		s.reply(550, "Could not rename")
		return
	}
	localTo, mountTo, isVirtualTo, err := s.resolvePath(target)
	if err != nil || isVirtualTo {
		s.reply(550, "Could not rename")
		return
	}
	if mountFrom == nil || !mountFrom.Writable || mountTo == nil || !mountTo.Writable {
		s.reply(550, "Could not access file: operation not permitted")
		return
	}
	if err := os.Rename(localFrom, localTo); err != nil {
		s.reply(550, "Could not rename: "+err.Error())
		return
	}
	s.reply(250, "Rename successful")
}

func (s *ftpSession) handleSTAT(arg string) {
	if boolFieldM(s.cfg, "DisableSTAT") {
		s.reply(502, "Command not implemented")
		return
	}
	if strings.TrimSpace(arg) == "" {
		lines := []string{
			"Connected to " + s.localIP,
			"Logged in as " + s.username,
			"TYPE: " + s.transferType,
			"CWD: " + s.cwd,
		}
		s.replyLines(211, "FTP server status", lines, "End of status")
		return
	}
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, _, isVirtual, err := s.resolvePath(target)
	if err != nil {
		s.reply(550, "STAT issue: "+err.Error())
		return
	}
	var lines []string
	if isVirtual {
		for _, e := range s.virtualRootEntries() {
			lines = append(lines, strings.TrimSuffix(formatFTPList([]ftpListEntry{e}, "list"), "\r\n"))
		}
	} else {
		st, err := os.Stat(local)
		if err != nil {
			s.reply(550, "STAT issue: "+err.Error())
			return
		}
		if st.IsDir() {
			des, _ := os.ReadDir(local)
			for _, de := range des {
				info, ierr := de.Info()
				if ierr != nil {
					continue
				}
				lines = append(lines, strings.TrimSuffix(formatFTPList([]ftpListEntry{{Name: de.Name(), IsDir: de.IsDir(), Size: info.Size(), ModTime: info.ModTime(), Mode: info.Mode()}}, "list"), "\r\n"))
			}
		} else {
			lines = append(lines, strings.TrimSuffix(formatFTPList([]ftpListEntry{{Name: filepath.Base(local), IsDir: false, Size: st.Size(), ModTime: st.ModTime(), Mode: st.Mode()}}, "list"), "\r\n"))
		}
	}
	s.replyLines(211, "Status of "+target, lines, "End of status")
}

func (s *ftpSession) handleSITE(arg string) {
	if boolFieldM(s.cfg, "DisableSite") {
		s.reply(502, "Command not implemented")
		return
	}
	fields := strings.Fields(arg)
	if len(fields) >= 3 && strings.EqualFold(fields[0], "CHMOD") {
		modeVal, err := strconv.ParseUint(fields[1], 8, 32)
		if err != nil {
			s.reply(501, "Invalid mode")
			return
		}
		target := s.cleanVirtual(strings.Join(fields[2:], " "))
		local, mount, isVirtual, err := s.resolvePath(target)
		if err != nil || isVirtual || mount == nil || !mount.Writable {
			s.reply(550, "Could not access file: operation not permitted")
			return
		}
		if err := os.Chmod(local, os.FileMode(modeVal)); err != nil {
			s.reply(550, err.Error())
			return
		}
		s.reply(200, "SITE CHMOD command successful")
		return
	}
	s.reply(200, "SITE command successful")
}

func (s *ftpSession) handleHASH(arg string) {
	if !boolFieldM(s.cfg, "EnableHASH") {
		s.reply(502, "Command not implemented")
		return
	}
	target := s.cleanVirtual(strings.TrimSpace(arg))
	local, _, isVirtual, err := s.resolvePath(target)
	if err != nil || isVirtual {
		s.reply(550, "Could not access file")
		return
	}
	f, err := os.Open(local)
	if err != nil {
		s.reply(550, "Could not access file: "+err.Error())
		return
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		s.reply(550, "Could not read file: "+err.Error())
		return
	}
	st, _ := f.Stat()
	s.reply(213, fmt.Sprintf("SHA-256 0-%d %s %s", st.Size(), hex.EncodeToString(h.Sum(nil)), target))
}

// Keep bytes import used (for future extensions).
var _ = bytes.MinRead
