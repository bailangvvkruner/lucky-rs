package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// G5 PortForward module (behavioral restoration of Lucky 3.10.0)
// ---------------------------------------------------------------------------

type pfConfigure struct {
	Enable                              bool `json:"Enable"`
	PortForwardsLimit                   int  `json:"PortForwardsLimit"`
	TCPPortforwardMaxConnections        int  `json:"TCPPortforwardMaxConnections"`
	UDPReadTargetDataMaxgoroutineCount  int  `json:"UDPReadTargetDataMaxgoroutineCount"`
	Nolimit                             bool `json:"Nolimit"`
	IPUploadRateLimitEnabled            bool `json:"IPUploadRateLimitEnabled"`
	IPUploadRateLimit                   int  `json:"IPUploadRateLimit"`
	IPDownloadRateLimitEnabled          bool `json:"IPDownloadRateLimitEnabled"`
	IPDownloadRateLimit                 int  `json:"IPDownloadRateLimit"`
	ConnectionUploadRateLimitEnabled    bool `json:"ConnectionUploadRateLimitEnabled"`
	ConnectionUploadRateLimit           int  `json:"ConnectionUploadRateLimit"`
	ConnectionDownloadRateLimitEnabled  bool `json:"ConnectionDownloadRateLimitEnabled"`
	ConnectionDownloadRateLimit         int  `json:"ConnectionDownloadRateLimit"`
	IPConnectionsLimit                  bool `json:"IPConnectionsLimit"`
	IPMaxConnections                    int  `json:"IPMaxConnections"`
	ConfVer                             int  `json:"ConfVer"`
}

func defaultPFConfigure() pfConfigure {
	return pfConfigure{
		Enable:                             true,
		PortForwardsLimit:                  128,
		TCPPortforwardMaxConnections:       1024,
		UDPReadTargetDataMaxgoroutineCount: 1024,
		ConfVer:                            3,
	}
}

type pfOptions struct {
	DisableSelfForwardingCheck                   bool   `json:"DisableSelfForwardingCheck"`
	SingleProxyMaxTCPConnections                 int    `json:"SingleProxyMaxTCPConnections,omitempty"`
	SingleProxyMaxUDPReadTargetDatagoroutineCount int   `json:"SingleProxyMaxUDPReadTargetDatagoroutineCount"`
	UDPSessionTimeout                            int    `json:"UDPSessionTimeout"`
	TCPListenTLS                                 bool   `json:"TCPListenTLS"`
	TCPRelayTLS                                  bool   `json:"TCPRelayTLS"`
	TCPRelayTLSServerName                        string `json:"TCPRelayTLSServerName"`
	TCPRelayTLSInsecureSkipVerify                bool   `json:"TCPRelayTLSInsecureSkipVerify"`
	TCPStreamEncryptionSource                    bool   `json:"TCPStreamEncryptionSource"`
	TCPStreamEncryptionAccept                    bool   `json:"TCPStreamEncryptionAccept"`
	TCPStreamEncryptionKey                       string `json:"TCPStreamEncryptionKey"`
	SinglePortSpeedLimit                         bool   `json:"SinglePortSpeedLimit"`
	SinglePortSendSpeedLimit                     int    `json:"SinglePortSendSpeedLimit"`
	SinglePortReceSpeedLimit                     int    `json:"SinglePortReceSpeedLimit"`
	RuleSpeedLimit                               bool   `json:"RuleSpeedLimit"`
	RuleSendSpeedLimit                           int    `json:"RuleSendSpeedLimit"`
	RuleReceSpeedLimit                           int    `json:"RuleReceSpeedLimit"`
	UDPPacketSize                                int    `json:"UDPPacketSize"`
	UDPPacketSourceEncryption                    bool   `json:"UDPPacketSourceEncryption"`
	UDPPacketAcceptEncryption                    bool   `json:"UDPPacketAcceptEncryption"`
	UDPPacketEncryptionKey                       string `json:"UDPPacketEncryptionKey"`
	SecurityGroupAccessMode                      string `json:"SecurityGroupAccessMode"`
}

type pfRule struct {
	GroupKey          string    `json:"GroupKey"`
	Key               string    `json:"Key"`
	Name              string    `json:"Name"`
	ForwardTypes      []string  `json:"ForwardTypes"`
	Enable            bool      `json:"Enable"`
	ListenAddress     string    `json:"ListenAddress"`
	ListenPorts       string    `json:"ListenPorts"`
	TargetAddressList []string  `json:"TargetAddressList"`
	TargetPorts       string    `json:"TargetPorts"`
	Options           pfOptions `json:"Options"`

	// Detail-only fields.
	DiaglogShowMode             string `json:"DiaglogShowMode"`
	OpenFirewallPorts           bool   `json:"OpenFirewallPorts"`
	LogLevel                    int    `json:"LogLevel"`
	AccessLogMaxNum             int    `json:"AccessLogMaxNum"`
	WebListShowLastLogMaxCount  int    `json:"WebListShowLastLogMaxCount"`

	// Runtime state.
	State         string `json:"State"`
	RuntimeStatus string `json:"RuntimeStatus"`
	RuntimeReason string `json:"RuntimeReason"`
	RuntimeSince  int64  `json:"RuntimeSince"`

	runtime *pfRuleRuntime `json:"-"`
}

type pfListRule struct {
	GroupKey          string    `json:"GroupKey"`
	Key               string    `json:"Key"`
	Name              string    `json:"Name"`
	ForwardTypes      []string  `json:"ForwardTypes"`
	Enable            bool      `json:"Enable"`
	ListenAddress     string    `json:"ListenAddress"`
	ListenPorts       string    `json:"ListenPorts"`
	TargetAddressList []string  `json:"TargetAddressList"`
	TargetPorts       string    `json:"TargetPorts"`
	Options           pfOptions `json:"Options"`
	State             string    `json:"State"`
	RuntimeStatus     string    `json:"RuntimeStatus"`
	RuntimeReason     string    `json:"RuntimeReason"`
	RuntimeSince      int64     `json:"RuntimeSince"`
}

type pfDetailRule struct {
	Name                        string    `json:"Name"`
	Key                         string    `json:"Key"`
	Enable                      bool      `json:"Enable"`
	DiaglogShowMode             string    `json:"DiaglogShowMode"`
	ForwardTypes                []string  `json:"ForwardTypes"`
	ListenAddress               string    `json:"ListenAddress"`
	ListenPorts                 string    `json:"ListenPorts"`
	TargetAddressList           []string  `json:"TargetAddressList"`
	TargetPorts                 string    `json:"TargetPorts"`
	Options                     pfOptions `json:"Options"`
	OpenFirewallPorts           bool      `json:"OpenFirewallPorts"`
	LogLevel                    int       `json:"LogLevel"`
	AccessLogMaxNum             int       `json:"AccessLogMaxNum"`
	WebListShowLastLogMaxCount  int       `json:"WebListShowLastLogMaxCount"`
}

type pfLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
	decision   string `json:"-"`
}

type pfStats struct {
	DownloadBytesPerSecond int64 `json:"DownloadBytesPerSecond"`
	UploadBytesPerSecond   int64 `json:"UploadBytesPerSecond"`
	SpeedReady             bool  `json:"SpeedReady"`
	UDPQueueDrops          int64 `json:"UDPQueueDrops"`
	TrafficIn              int64 `json:"TrafficIn"`
	TrafficOut             int64 `json:"TrafficOut"`
	TCPCurrentConnections  int64 `json:"TCPCurrentConnections"`
	UDPCurrentConnections  int64 `json:"UDPCurrentConnections"`
}

type pfUDPClient struct {
	remote  *net.UDPAddr
	up      *net.UDPConn
	last    int64
	closed  bool
}

type pfRuleRuntime struct {
	stopCh    chan struct{}
	listeners []net.Listener
	packets   []net.PacketConn
	mu        sync.Mutex
	closed    bool
	tcpConns  int64
	udpConns  int64
	byteIn    int64
	byteOut   int64
	udpDrops  int64
	udpClients map[string]*pfUDPClient
}

type pfManager struct {
	mu          sync.Mutex
	dir         string
	path        string
	cfg         pfConfigure
	rules       []*pfRule
	securityCfg map[string]any
	logs        map[string][]pfLogEntry
	runtimes    map[string]*pfRuleRuntime
}

func newPortForwardManager(dataDir string) *pfManager {
	m := &pfManager{
		dir:         dataDir,
		path:        filepath.Join(dataDir, "lucky_portforward.lkcf"),
		cfg:         defaultPFConfigure(),
		securityCfg: map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
		logs:        map[string][]pfLogEntry{},
		runtimes:    map[string]*pfRuleRuntime{},
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var wrap struct {
				RuleList        []*pfRule         `json:"PortForwardsRuleList"`
				Configure       *pfConfigure      `json:"PortForwardsConfigure"`
				SecurityConfig  map[string]any    `json:"securityConfig"`
			}
			if json.Unmarshal(plain, &wrap) == nil {
				if wrap.Configure != nil {
					m.cfg = *wrap.Configure
				}
				m.rules = wrap.RuleList
				if wrap.SecurityConfig != nil {
					m.securityCfg = wrap.SecurityConfig
				}
			}
		}
	}
	m.mu.Lock()
	for _, r := range m.rules {
		r.runtime = nil
		if r.GroupKey == "" {
			r.GroupKey = "default"
		}
		if r.Options.UDPSessionTimeout == 0 {
			r.Options.UDPSessionTimeout = 30
		}
		if r.Options.UDPPacketSize == 0 {
			r.Options.UDPPacketSize = 1500
		}
		if r.Options.SecurityGroupAccessMode == "" {
			r.Options.SecurityGroupAccessMode = "disabled"
		}
		m.reloadRuleLocked(r)
	}
	m.mu.Unlock()
	return m
}

func (m *pfManager) saveLocked() error {
	var list any
	if len(m.rules) > 0 {
		saved := make([]*pfRule, 0, len(m.rules))
		for _, r := range m.rules {
			cp := *r
			cp.runtime = nil
			cp.State = ""
			cp.RuntimeStatus = ""
			cp.RuntimeReason = ""
			cp.RuntimeSince = 0
			saved = append(saved, &cp)
		}
		list = saved
	}
	wrap := map[string]any{
		"PortForwardsRuleList":     list,
		"PortForwardsConfigure":    m.cfg,
		"securityConfig":           m.securityCfg,
	}
	b, _ := json.MarshalIndent(wrap, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func (m *pfManager) findLocked(key string) (int, *pfRule) {
	for i, r := range m.rules {
		if r.Key == key {
			return i, r
		}
	}
	return -1, nil
}

func (m *pfManager) addLogLocked(r *pfRule, level, decision, content string) {
	if r.LogLevel <= 0 {
		return
	}
	if level == "info" && r.LogLevel < 3 {
		return
	}
	if level == "warn" && r.LogLevel < 2 {
		return
	}
	entry := pfLogEntry{
		LogContent: content,
		LogTime:    time.Now().Format("2006/01/02 15:04:05"),
		ShowTime:   false,
		Level:      level,
		decision:   decision,
	}
	max := r.AccessLogMaxNum
	if max <= 0 {
		max = 256
	}
	logs := append([]pfLogEntry{entry}, m.logs[r.Key]...)
	if len(logs) > max {
		logs = logs[:max]
	}
	m.logs[r.Key] = logs
}

func pfParsePorts(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	out := []int{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.Index(part, "-"); idx > 0 {
			a, err := strconv.Atoi(part[:idx])
			if err != nil {
				return nil, fmt.Errorf("port format is wrong :%v", err)
			}
			b, err := strconv.Atoi(part[idx+1:])
			if err != nil {
				return nil, fmt.Errorf("port format is wrong :%v", err)
			}
			if a < 0 || b > 65535 || a > b {
				return nil, fmt.Errorf("port format is wrong :invalid range %s", part)
			}
			for p := a; p <= b; p++ {
				out = append(out, p)
			}
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("port format is wrong :%v", err)
		}
		if n < 0 || n > 65535 {
			return nil, fmt.Errorf("port format is wrong :port out of range %d", n)
		}
		out = append(out, n)
	}
	return out, nil
}

func (m *pfManager) normalizeRuleInput(in *pfRule, old *pfRule) {
	if in.GroupKey == "" {
		in.GroupKey = "default"
	}
	if len(in.ForwardTypes) == 0 {
		in.ForwardTypes = nil
	}
	if len(in.TargetAddressList) == 0 {
		in.TargetAddressList = nil
	} else {
		out := in.TargetAddressList[:0]
		for _, s := range in.TargetAddressList {
			s = strings.TrimSpace(s)
			if s != "" {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			in.TargetAddressList = nil
		} else {
			in.TargetAddressList = out
		}
	}
	if in.Options.UDPSessionTimeout == 0 {
		in.Options.UDPSessionTimeout = 30
	}
	if in.Options.UDPPacketSize == 0 {
		in.Options.UDPPacketSize = 1500
	}
	if in.Options.SecurityGroupAccessMode == "" {
		in.Options.SecurityGroupAccessMode = "disabled"
	}
	if old != nil {
		in.Key = old.Key
		in.GroupKey = old.GroupKey
	}
}

func (m *pfManager) reloadRuleLocked(r *pfRule) string {
	// Stop the previous runtime, if any.
	m.stopRuleRuntimeLocked(r)
	r.RuntimeSince = time.Now().Unix()
	if !m.cfg.Enable {
		r.RuntimeStatus = "stopped"
		r.RuntimeReason = ""
		r.State = ""
		return ""
	}
	if !r.Enable {
		r.RuntimeStatus = "stopped"
		r.RuntimeReason = ""
		r.State = ""
		return ""
	}
	if r.RuntimeStatus == "" {
		r.RuntimeStatus = "running"
	}
	// Validate forwarding types first.
	for _, ft := range r.ForwardTypes {
		if ft != "tcp" && ft != "udp" {
			msg := fmt.Sprintf("InitProxyList error:unsupport proxyType:%s", ft)
			r.RuntimeStatus = "failed"
			r.RuntimeReason = "configuration_invalid"
			r.State = msg
			return msg
		}
	}
	if len(r.ForwardTypes) == 0 {
		r.RuntimeStatus = "running"
		r.RuntimeReason = ""
		r.State = ""
		return ""
	}
	ports, err := pfParsePorts(r.ListenPorts)
	if err != nil {
		msg := fmt.Sprintf("GetListenPorts err:%s", err.Error())
		r.RuntimeStatus = "failed"
		r.RuntimeReason = "configuration_invalid"
		r.State = msg
		return msg
	}
	rt := &pfRuleRuntime{stopCh: make(chan struct{}), udpClients: map[string]*pfUDPClient{}}
	failed := []string{}
	started := 0
	for _, ft := range r.ForwardTypes {
		for _, port := range ports {
			addr := fmt.Sprintf(":%d", port)
			if r.ListenAddress != "" {
				addr = net.JoinHostPort(r.ListenAddress, strconv.Itoa(port))
			}
			if ft == "tcp" {
				var ln net.Listener
				var lerr error
				if r.Options.TCPListenTLS {
					cert, cerr := generateSelfSignedCert()
					if cerr != nil {
						lerr = cerr
					} else {
						ln, lerr = tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
					}
				} else {
					ln, lerr = net.Listen("tcp", addr)
				}
				if lerr != nil {
					failed = append(failed, fmt.Sprintf("tcp:%d", port))
					continue
				}
				rt.listeners = append(rt.listeners, ln)
				started++
				m.addLogLocked(r, "info", "", fmt.Sprintf("转发服务已启动：tcp@%s ===> %s", addr, pfTargetLabel(r, 0)))
				go m.acceptTCPLoop(r, rt, ln, addr)
			} else {
				pc, lerr := net.ListenPacket("udp", addr)
				if lerr != nil {
					failed = append(failed, fmt.Sprintf("udp:%d", port))
					continue
				}
				rt.packets = append(rt.packets, pc)
				started++
				m.addLogLocked(r, "info", "", fmt.Sprintf("转发服务已启动：udp@%s ===> %s", addr, pfTargetLabel(r, 0)))
				go m.readUDPLoop(r, rt, pc, addr)
			}
		}
	}
	if len(failed) > 0 {
		for _, ln := range rt.listeners {
			_ = ln.Close()
		}
		for _, pc := range rt.packets {
			_ = pc.Close()
		}
		close(rt.stopCh)
		detail := strings.Join(failed, ", ")
		r.RuntimeStatus = "failed"
		r.RuntimeReason = "listen_failed"
		r.State = fmt.Sprintf("以下%d个端口监听失败，请更换端口  [%s] ", len(failed), detail)
		return fmt.Sprintf("%d proxy listeners failed: [%s]", len(failed), detail)
	}
	_ = started
	r.runtime = rt
	m.runtimes[r.Key] = rt
	r.RuntimeStatus = "running"
	r.RuntimeReason = ""
	r.State = ""
	return ""
}

func (m *pfManager) stopRuleRuntimeLocked(r *pfRule) {
	rt, ok := m.runtimes[r.Key]
	if !ok || rt == nil {
		r.runtime = nil
		delete(m.runtimes, r.Key)
		return
	}
	rt.mu.Lock()
	if !rt.closed {
		rt.closed = true
		close(rt.stopCh)
		for _, ln := range rt.listeners {
			_ = ln.Close()
		}
		for _, pc := range rt.packets {
			_ = pc.Close()
		}
		for _, c := range rt.udpClients {
			if c.up != nil && !c.closed {
				c.closed = true
				_ = c.up.Close()
			}
		}
		rt.udpClients = map[string]*pfUDPClient{}
	}
	rt.mu.Unlock()
	delete(m.runtimes, r.Key)
	r.runtime = nil
}

func pfTargetLabel(r *pfRule, idx int) string {
	if len(r.TargetAddressList) == 0 {
		return "[]:"
	}
	ti := idx % len(r.TargetAddressList)
	addr := r.TargetAddressList[ti]
	port := pfTargetPort(r, ti)
	return fmt.Sprintf("[%s]:%s", addr, port)
}

func pfTargetPort(r *pfRule, idx int) string {
	tp := strings.ReplaceAll(strings.TrimSpace(r.TargetPorts), " ", "")
	if tp == "" {
		return ""
	}
	parts := strings.Split(tp, ",")
	if len(parts) == 1 {
		return parts[0]
	}
	if len(parts) == len(r.TargetAddressList) && len(r.TargetAddressList) > 1 {
		return parts[idx%len(parts)]
	}
	return parts[0]
}

func (m *pfManager) pickTarget(r *pfRule, rr int) (string, string) {
	if len(r.TargetAddressList) == 0 {
		return "", ""
	}
	ti := rr % len(r.TargetAddressList)
	return r.TargetAddressList[ti], pfTargetPort(r, ti)
}

func (m *pfManager) acceptTCPLoop(r *pfRule, rt *pfRuleRuntime, ln net.Listener, addr string) {
	rr := 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		idx := rr
		rr++
		go m.handleTCPConn(r, rt, conn, addr, idx)
	}
}

func (m *pfManager) handleTCPConn(r *pfRule, rt *pfRuleRuntime, client net.Conn, addr string, rr int) {
	max := r.Options.SingleProxyMaxTCPConnections
	cur := atomic.LoadInt64(&rt.tcpConns)
	if max <= 0 || cur >= int64(max) {
		m.mu.Lock()
		m.addLogLocked(r, "warn", "blocked", fmt.Sprintf("tcp@%s 已达到连接数限制：maximum number of single-port TCP connections exceeded [%d]", addr, max))
		m.mu.Unlock()
		_ = client.Close()
		return
	}
	atomic.AddInt64(&rt.tcpConns, 1)
	defer atomic.AddInt64(&rt.tcpConns, -1)
	targetAddr, targetPort := m.pickTarget(r, rr)
	if targetAddr == "" || targetPort == "" {
		m.mu.Lock()
		m.addLogLocked(r, "warn", "blocked", fmt.Sprintf("tcp@%s 的客户端 %s 转发失败：目标地址未配置", addr, client.RemoteAddr().String()))
		m.mu.Unlock()
		_ = client.Close()
		return
	}
	dst := net.JoinHostPort(targetAddr, targetPort)
	var upstream net.Conn
	var err error
	if r.Options.TCPRelayTLS {
		dialer := &net.Dialer{Timeout: 8 * time.Second}
		cfg := &tls.Config{InsecureSkipVerify: r.Options.TCPRelayTLSInsecureSkipVerify, ServerName: r.Options.TCPRelayTLSServerName}
		upstream, err = tls.DialWithDialer(dialer, "tcp", dst, cfg)
	} else {
		upstream, err = net.DialTimeout("tcp", dst, 8*time.Second)
	}
	if err != nil {
		m.mu.Lock()
		m.addLogLocked(r, "warn", "blocked", fmt.Sprintf("tcp@%s 的客户端 %s 连接目标 %s 失败：%v", addr, client.RemoteAddr().String(), dst, err))
		m.mu.Unlock()
		_ = client.Close()
		return
	}
	m.mu.Lock()
	m.addLogLocked(r, "info", "allowed", fmt.Sprintf("tcp@%s 的客户端 %s 连接到 %s", addr, client.RemoteAddr().String(), dst))
	m.mu.Unlock()
	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(upstream, client)
		atomic.AddInt64(&rt.byteIn, n)
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(client, upstream)
		atomic.AddInt64(&rt.byteOut, n)
		done <- struct{}{}
	}()
	<-done
	_ = upstream.Close()
	_ = client.Close()
}

func (m *pfManager) readUDPLoop(r *pfRule, rt *pfRuleRuntime, pc net.PacketConn, addr string) {
	buf := make([]byte, 65535)
	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		remAddr, ok := remote.(*net.UDPAddr)
		if !ok {
			continue
		}
		key := remAddr.String()
		var newClient *pfUDPClient
		var allowedMsg, blockedMsg string
		var up *net.UDPConn
		rt.mu.Lock()
		if rt.closed {
			rt.mu.Unlock()
			return
		}
		cl := rt.udpClients[key]
		if cl == nil {
			maxSessions := r.Options.SingleProxyMaxUDPReadTargetDatagoroutineCount
			if maxSessions <= 0 || len(rt.udpClients) >= maxSessions {
				atomic.AddInt64(&rt.udpDrops, 1)
				blockedMsg = fmt.Sprintf("udp@%s 已达到会话限制：maximum number of single-port UDP sessions exceeded [%d]", addr, maxSessions)
				rt.mu.Unlock()
				m.mu.Lock()
				m.addLogLocked(r, "warn", "blocked", blockedMsg)
				m.mu.Unlock()
				continue
			}
			targetAddr, targetPort := m.pickTarget(r, len(rt.udpClients))
			if targetAddr == "" || targetPort == "" {
				blockedMsg = fmt.Sprintf("udp@%s 的客户端 %s 转发失败：目标地址未配置", addr, key)
				rt.mu.Unlock()
				m.mu.Lock()
				m.addLogLocked(r, "warn", "blocked", blockedMsg)
				m.mu.Unlock()
				continue
			}
			uaddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(targetAddr, targetPort))
			if err != nil {
				rt.mu.Unlock()
				continue
			}
			u, err := net.DialUDP("udp", nil, uaddr)
			if err != nil {
				blockedMsg = fmt.Sprintf("udp@%s 的客户端 %s 连接目标失败：%v", addr, key, err)
				rt.mu.Unlock()
				m.mu.Lock()
				m.addLogLocked(r, "warn", "blocked", blockedMsg)
				m.mu.Unlock()
				continue
			}
			cl = &pfUDPClient{remote: remAddr, up: u, last: time.Now().UnixMilli()}
			rt.udpClients[key] = cl
			newClient = cl
			allowedMsg = fmt.Sprintf("udp@%s 的客户端 %s 连接到 [%s]:%s", addr, key, targetAddr, targetPort)
		}
		cl.last = time.Now().UnixMilli()
		up = cl.up
		rt.mu.Unlock()
		if newClient != nil && allowedMsg != "" {
			m.mu.Lock()
			m.addLogLocked(r, "info", "allowed", allowedMsg)
			m.mu.Unlock()
			go m.udpSessionReader(r, rt, pc, newClient, key, addr)
		}
		if up != nil {
			if _, werr := up.Write(buf[:n]); werr == nil {
				atomic.AddInt64(&rt.byteOut, int64(n))
			}
		}
	}
}

func (m *pfManager) udpSessionReader(r *pfRule, rt *pfRuleRuntime, pc net.PacketConn, cl *pfUDPClient, key, addr string) {
	buf := make([]byte, 65535)
	timeout := r.Options.UDPSessionTimeout
	if timeout <= 0 {
		timeout = 30
	}
	for {
		_ = cl.up.SetReadDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
		n, err := cl.up.Read(buf)
		if err != nil {
			break
		}
		cl.last = time.Now().UnixMilli()
		atomic.AddInt64(&rt.byteIn, int64(n))
		if _, werr := pc.WriteTo(buf[:n], cl.remote); werr != nil {
			break
		}
	}
	rt.mu.Lock()
	if cur, ok := rt.udpClients[key]; ok && cur == cl {
		delete(rt.udpClients, key)
	}
	rt.mu.Unlock()
	if !cl.closed {
		cl.closed = true
		_ = cl.up.Close()
	}
}

// ---------------------------------------------------------------------------
// HTTP API
// ---------------------------------------------------------------------------

func (m *pfManager) handle(w http.ResponseWriter, r *http.Request, p string) {
	switch {
	case p == "/api/portforwards":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleList(w, r)
	case p == "/api/portforwards_lite":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleListLite(w, r)
	case p == "/api/portforward/configure":
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			cfg := m.cfg
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"configure": cfg, "ret": 0})
		case http.MethodPut:
			m.handleConfigurePut(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
	case p == "/api/portforward/enable":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleEnable(w, r)
	case p == "/api/portforward/ruleorderadjustment":
		if r.Method != http.MethodPut {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleOrder(w, r)
	case p == "/api/portforward":
		switch r.Method {
		case http.MethodPost:
			m.handleAdd(w, r)
		case http.MethodPut:
			m.handleUpdate(w, r)
		case http.MethodDelete:
			m.handleDelete(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
	case strings.HasPrefix(p, "/api/portforward/"):
		rest := strings.TrimPrefix(p, "/api/portforward/")
		if strings.HasSuffix(rest, "/logs") {
			if r.Method != http.MethodGet {
				writePlain(w, http.StatusNotFound, "Are you ok？")
				return
			}
			key := strings.TrimSuffix(rest, "/logs")
			m.handleLogs(w, r, key)
			return
		}
		if r.Method != http.MethodGet || strings.Contains(rest, "/") {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleDetail(w, r, rest)
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *pfManager) handleList(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	var list any
	stats := map[string]pfStats{}
	if len(m.rules) > 0 {
		items := make([]pfListRule, 0, len(m.rules))
		for _, rule := range m.rules {
			items = append(items, pfListRule{
				GroupKey: rule.GroupKey, Key: rule.Key, Name: rule.Name,
				ForwardTypes: rule.ForwardTypes, Enable: rule.Enable,
				ListenAddress: rule.ListenAddress, ListenPorts: rule.ListenPorts,
				TargetAddressList: rule.TargetAddressList, TargetPorts: rule.TargetPorts,
				Options: rule.Options, State: rule.State,
				RuntimeStatus: rule.RuntimeStatus, RuntimeReason: rule.RuntimeReason,
				RuntimeSince: rule.RuntimeSince,
			})
			stats[rule.Key] = m.statsLocked(rule.Key)
		}
		list = items
	}
	groupRev := pfGroupRevision(m.rules)
	disabled := !m.cfg.Enable
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"Moduledisable": disabled,
		"groupError":    "",
		"groupRevision": groupRev,
		"groups":        []any{map[string]any{"Key": "default", "Name": "", "Collapsed": false}},
		"list":          list,
		"ret":           0,
		"statistics":    stats,
	})
}

func pfGroupRevision(rules []*pfRule) string {
	h := sha256.New()
	for _, r := range rules {
		b, _ := json.Marshal(r)
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (m *pfManager) statsLocked(key string) pfStats {
	st := pfStats{}
	if rt, ok := m.runtimes[key]; ok && rt != nil {
		st.TrafficIn = atomic.LoadInt64(&rt.byteIn)
		st.TrafficOut = atomic.LoadInt64(&rt.byteOut)
		st.TCPCurrentConnections = atomic.LoadInt64(&rt.tcpConns)
		st.UDPCurrentConnections = int64(len(rt.udpClients))
		st.UDPQueueDrops = atomic.LoadInt64(&rt.udpDrops)
	}
	return st
}

func (m *pfManager) handleListLite(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	var list any
	if len(m.rules) > 0 {
		items := make([]map[string]any, 0, len(m.rules))
		for _, rule := range m.rules {
			items = append(items, map[string]any{"Name": rule.Name, "Key": rule.Key})
		}
		list = items
	}
	disabled := !m.cfg.Enable
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"Moduledisable": disabled, "list": list, "ret": 0})
}

func (m *pfManager) handleDetail(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.Lock()
	_, rule := m.findLocked(key)
	if rule == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	detail := pfDetailRule{
		Name: rule.Name, Key: rule.Key, Enable: rule.Enable,
		DiaglogShowMode: rule.DiaglogShowMode, ForwardTypes: rule.ForwardTypes,
		ListenAddress: rule.ListenAddress, ListenPorts: rule.ListenPorts,
		TargetAddressList: rule.TargetAddressList, TargetPorts: rule.TargetPorts,
		Options: rule.Options, OpenFirewallPorts: rule.OpenFirewallPorts,
		LogLevel: rule.LogLevel, AccessLogMaxNum: rule.AccessLogMaxNum,
		WebListShowLastLogMaxCount: rule.WebListShowLastLogMaxCount,
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0, "rule": detail})
}

func pfDecodeRule(r *http.Request) (*pfRule, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var rule pfRule
	if err := json.Unmarshal(body, &rule); err != nil {
		return nil, err
	}
	return &rule, nil
}

func (m *pfManager) handleAdd(w http.ResponseWriter, r *http.Request) {
	in, err := pfDecodeRule(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	if _, err := pfParsePorts(in.ListenPorts); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "GetListenPorts err:" + err.Error(), "ret": 4})
		return
	}
	m.mu.Lock()
	if in.Name != "" {
		for _, rule := range m.rules {
			if rule.Name == in.Name {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "RuleNameExists", "ret": 4})
				return
			}
		}
	}
	m.normalizeRuleInput(in, nil)
	in.Key = storageRandomKey(16)
	m.logs[in.Key] = []pfLogEntry{}
	m.rules = append(m.rules, in)
	warning := m.reloadRuleLocked(in)
	_ = m.saveLocked()
	memMax := in.AccessLogMaxNum
	if memMax <= 0 {
		memMax = 256
	}
	resp := map[string]any{
		"key": in.Key,
		"logSettingsExpected": map[string]any{
			"localEnabled": false, "locationKey": "", "memoryMaxEntries": memMax,
			"retentionDays": 0, "archiveEnabled": false, "status": "active",
		},
		"ret": 0,
	}
	if warning != "" {
		resp["warning"] = warning
	}
	m.mu.Unlock()
	writeJSON(w, 200, resp)
}

func (m *pfManager) handleUpdate(w http.ResponseWriter, r *http.Request) {
	in, err := pfDecodeRule(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	if _, err := pfParsePorts(in.ListenPorts); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "GetListenPorts err:" + err.Error(), "ret": 4})
		return
	}
	m.mu.Lock()
	idx, old := m.findLocked(in.Key)
	if old == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "option rule error:ItemNotFoundForKey " + in.Key, "ret": 1})
		return
	}
	if in.Name != "" {
		for i, rule := range m.rules {
			if i != idx && rule.Name == in.Name {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "RuleNameExists", "ret": 4})
				return
			}
		}
	}
	m.normalizeRuleInput(in, old)
	in.runtime = nil
	m.rules[idx] = in
	warning := m.reloadRuleLocked(in)
	_ = m.saveLocked()
	resp := map[string]any{"key": in.Key, "ret": 0}
	if warning != "" {
		resp["warning"] = warning
	}
	m.mu.Unlock()
	writeJSON(w, 200, resp)
}

func (m *pfManager) handleDelete(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	m.mu.Lock()
	idx, rule := m.findLocked(key)
	if rule == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "delete rule error:ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	m.stopRuleRuntimeLocked(rule)
	m.rules = append(m.rules[:idx], m.rules[idx+1:]...)
	delete(m.logs, key)
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *pfManager) handleEnable(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	enable := strings.EqualFold(r.URL.Query().Get("enable"), "true") || r.URL.Query().Get("enable") == "1"
	m.mu.Lock()
	_, rule := m.findLocked(key)
	if rule == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "option rule error:ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	rule.Enable = enable
	warning := m.reloadRuleLocked(rule)
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0, "warning": warning})
}

func (m *pfManager) handleConfigurePut(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	var cfg pfConfigure
	if err := json.Unmarshal(body, &cfg); err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	m.cfg = cfg
	for _, rule := range m.rules {
		m.reloadRuleLocked(rule)
	}
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *pfManager) handleOrder(w http.ResponseWriter, r *http.Request) {
	list, err := cronReadStringArray(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	if len(list) != len(m.rules) {
		msg := fmt.Sprintf("IllegalOperation 002 [%d:%d]", len(m.rules), len(list))
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": 2})
		return
	}
	byKey := map[string]*pfRule{}
	for _, rule := range m.rules {
		byKey[rule.Key] = rule
	}
	seen := map[string]bool{}
	newRules := make([]*pfRule, 0, len(list))
	for _, k := range list {
		rule, ok := byKey[k]
		if !ok {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + k, "ret": 2})
			return
		}
		if seen[k] {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "IllegalOperation duplicate key " + k, "ret": 2})
			return
		}
		seen[k] = true
		newRules = append(newRules, rule)
	}
	m.rules = newRules
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *pfManager) handleLogs(w http.ResponseWriter, r *http.Request, key string) {
	page := numField(map[string]any{"v": r.URL.Query().Get("page")}, "v", 1)
	if page < 1 {
		page = 1
	}
	pageSize := numField(map[string]any{"v": r.URL.Query().Get("pageSize")}, "v", 20)
	if pageSize < 1 {
		pageSize = 20
	}
	decision := r.URL.Query().Get("accessDecision")
	if decision == "" {
		decision = "all"
	}
	if decision != "all" && decision != "blocked" && decision != "allowed" {
		writeJSON(w, 200, map[string]any{"msg": "invalid accessDecision", "ret": 1})
		return
	}
	m.mu.Lock()
	_, rule := m.findLocked(key)
	if rule == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	all := m.logs[key]
	filtered := make([]pfLogEntry, 0, len(all))
	for _, e := range all {
		if decision == "all" || e.decision == decision {
			filtered = append(filtered, e)
		}
	}
	m.mu.Unlock()
	total := len(filtered)
	var pageLogs any
	start := (page - 1) * pageSize
	if start < total && start >= 0 {
		end := start + pageSize
		if end > total {
			end = total
		}
		if end > start {
			pageLogs = filtered[start:end]
		}
	}
	loaded := page * pageSize
	if loaded > total {
		loaded = total
	}
	writeJSON(w, 200, map[string]any{
		"accessDecision": decision,
		"hasMore":        page*pageSize < total,
		"loadedCount":    loaded,
		"logs":           pageLogs,
		"msg":            "",
		"page":           page,
		"pageSize":       pageSize,
		"partial":        false,
		"ret":            0,
		"total":          total,
		"totalExact":     true,
	})
}
