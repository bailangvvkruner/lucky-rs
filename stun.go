package main

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// G6 STUN module (behavioral restoration of Lucky 3.10.0)
// ---------------------------------------------------------------------------

type stunConfigure struct {
	EnableModule                             bool     `json:"EnableModule"`
	WebhookEnable                            bool     `json:"WebhookEnable"`
	WebhookOnlyAddrChange                    bool     `json:"WebhookOnlyAddrChange"`
	ConfVer                                  int      `json:"ConfVer"`
	WebhookURL                               string   `json:"WebhookURL"`
	WebhookMethod                            string   `json:"WebhookMethod"`
	WebhookHeaders                           []string `json:"WebhookHeaders"`
	WebhookRequestBody                       string   `json:"WebhookRequestBody"`
	WebhookDisableCallbackSuccessContentCheck bool     `json:"WebhookDisableCallbackSuccessContentCheck"`
	WebhookSuccessContent                    []string `json:"WebhookSuccessContent"`
	WebhookNetworkType                       string   `json:"WebhookNetworkType"`
	WebhookLocalAddr                         string   `json:"WebhookLocalAddr"`
	WebhookProxy                             string   `json:"WebhookProxy"`
	WebhookProxyAddr                         string   `json:"WebhookProxyAddr"`
	WebhookProxyUser                         string   `json:"WebhookProxyUser"`
	WebhookProxyPassword                     string   `json:"WebhookProxyPassword"`
	WebhookInsecureSkipVerify                bool     `json:"WebhookInsecureSkipVerify"`
	WebHookTimeout                           int      `json:"WebHookTimeout"`
	RetryCount                               int      `json:"RetryCount"`
	RetryInterval                            int      `json:"RetryInterval"`
	GlobalStunServerList                     []string `json:"GlobalStunServerList"`
}

type stunRule struct {
	GroupKey                                   string    `json:"GroupKey,omitempty"`
	Name                                       string    `json:"Name"`
	Key                                        string    `json:"Key"`
	Enable                                     bool      `json:"Enable"`
	DiaglogShowMode                            string    `json:"DiaglogShowMode"`
	StunType                                   string    `json:"StunType"`
	UseGlobalStunServerList                    bool      `json:"UseGlobalStunServerList"`
	StunServerList                             []string  `json:"StunServerList"`
	TcpKeepAliveServerList                     []string  `json:"TcpKeepAliveServerList"`
	StunListenType                             string    `json:"StunListenType"`
	SpecifyNetworkInterface                    string    `json:"SpecifyNetworkInterface"`
	NetworkInterfaceReg                        string    `json:"NetworkInterfaceReg"`
	ListenIP                                   string    `json:"ListenIP"`
	ListenPort                                 int       `json:"ListenPort"`
	AutoOptionsFirewall                        bool      `json:"AutoOptionsFirewall"`
	DisableStunAvalidCheck                     bool      `json:"DisableStunAvalidCheck"`
	DisablePortForward                         bool      `json:"DisablePortForward"`
	TargetAddressList                          []string  `json:"TargetAddressList"`
	TargetPort                                 int       `json:"TargetPort"`
	NatPMP                                     bool      `json:"NatPMP"`
	UPnP                                       bool      `json:"UPnP"`
	UPnPGawayIP                                string    `json:"UPnPGawayIP"`
	UPnPLocalPort                              int       `json:"UPnPLocalPort"`
	UPnpLocalHost                              string    `json:"UPnpLocalHost"`
	UPnPInternalClientIP                       string    `json:"UPnPInternalClientIP"`
	UpnPDiyControlAPIUrl                       string    `json:"UpnPDiyControlAPIUrl"`
	NatPMPGateway                              string    `json:"NatPMPGateway"`
	StunHeartbeatInterval                      int       `json:"StunHeartbeatInterval"`
	StunTimeout                                int       `json:"StunTimeout"`
	StunRetryInterval                          int       `json:"StunRetryInterval"`
	StunAutoRetry                              bool      `json:"StunAutoRetry"`
	GlobalWebhook                              bool      `json:"GlobalWebhook"`
	WebhookEnable                              bool      `json:"WebhookEnable"`
	WebhookOnlyAddrChange                      bool      `json:"WebhookOnlyAddrChange"`
	WebhookURL                                 string    `json:"WebhookURL"`
	WebhookMethod                              string    `json:"WebhookMethod"`
	WebhookHeaders                             []string  `json:"WebhookHeaders"`
	WebhookRequestBody                         string    `json:"WebhookRequestBody"`
	WebhookDisableCallbackSuccessContentCheck  bool      `json:"WebhookDisableCallbackSuccessContentCheck"`
	WebhookSuccessContent                      []string  `json:"WebhookSuccessContent"`
	WebhookNetworkType                         string    `json:"WebhookNetworkType"`
	WebhookLocalAddr                           string    `json:"WebhookLocalAddr"`
	WebhookProxy                               string    `json:"WebhookProxy"`
	WebhookProxyAddr                           string    `json:"WebhookProxyAddr"`
	WebhookProxyUser                           string    `json:"WebhookProxyUser"`
	WebhookProxyPassword                       string    `json:"WebhookProxyPassword"`
	WebhookInsecureSkipVerify                  bool      `json:"WebhookInsecureSkipVerify"`
	WebHookTimeout                             int       `json:"WebHookTimeout"`
	RetryCount                                 int       `json:"RetryCount"`
	RetryInterval                              int       `json:"RetryInterval"`
	AutoAddPubAddrWhiteList                    bool      `json:"AutoAddPubAddrWhiteList"`
	Options                                    pfOptions `json:"Options"`
	LogLevel                                   int       `json:"LogLevel"`
	AccessLogMaxNum                            int       `json:"AccessLogMaxNum"`
	WebListShowLastLogMaxCount                 int       `json:"WebListShowLastLogMaxCount"`
	CallScript                                 bool      `json:"CallScript"`
	CallScriptContent                          string    `json:"CallScriptContent"`
}

type stunDetailRule struct {
	Name                                       string    `json:"Name"`
	Key                                        string    `json:"Key"`
	Enable                                     bool      `json:"Enable"`
	DiaglogShowMode                            string    `json:"DiaglogShowMode"`
	StunType                                   string    `json:"StunType"`
	UseGlobalStunServerList                    bool      `json:"UseGlobalStunServerList"`
	StunServerList                             []string  `json:"StunServerList"`
	TcpKeepAliveServerList                     []string  `json:"TcpKeepAliveServerList"`
	StunListenType                             string    `json:"StunListenType"`
	SpecifyNetworkInterface                    string    `json:"SpecifyNetworkInterface"`
	NetworkInterfaceReg                        string    `json:"NetworkInterfaceReg"`
	ListenIP                                   string    `json:"ListenIP"`
	ListenPort                                 int       `json:"ListenPort"`
	AutoOptionsFirewall                        bool      `json:"AutoOptionsFirewall"`
	DisableStunAvalidCheck                     bool      `json:"DisableStunAvalidCheck"`
	DisablePortForward                         bool      `json:"DisablePortForward"`
	TargetAddressList                          []string  `json:"TargetAddressList"`
	TargetPort                                 int       `json:"TargetPort"`
	NatPMP                                     bool      `json:"NatPMP"`
	UPnP                                       bool      `json:"UPnP"`
	UPnPGawayIP                                string    `json:"UPnPGawayIP"`
	UPnPLocalPort                              int       `json:"UPnPLocalPort"`
	UPnpLocalHost                              string    `json:"UPnpLocalHost"`
	UPnPInternalClientIP                       string    `json:"UPnPInternalClientIP"`
	UpnPDiyControlAPIUrl                       string    `json:"UpnPDiyControlAPIUrl"`
	NatPMPGateway                              string    `json:"NatPMPGateway"`
	StunHeartbeatInterval                      int       `json:"StunHeartbeatInterval"`
	StunTimeout                                int       `json:"StunTimeout"`
	StunRetryInterval                          int       `json:"StunRetryInterval"`
	StunAutoRetry                              bool      `json:"StunAutoRetry"`
	GlobalWebhook                              bool      `json:"GlobalWebhook"`
	WebhookEnable                              bool      `json:"WebhookEnable"`
	WebhookOnlyAddrChange                      bool      `json:"WebhookOnlyAddrChange"`
	WebhookURL                                 string    `json:"WebhookURL"`
	WebhookMethod                              string    `json:"WebhookMethod"`
	WebhookHeaders                             []string  `json:"WebhookHeaders"`
	WebhookRequestBody                         string    `json:"WebhookRequestBody"`
	WebhookDisableCallbackSuccessContentCheck  bool      `json:"WebhookDisableCallbackSuccessContentCheck"`
	WebhookSuccessContent                      []string  `json:"WebhookSuccessContent"`
	WebhookNetworkType                         string    `json:"WebhookNetworkType"`
	WebhookLocalAddr                           string    `json:"WebhookLocalAddr"`
	WebhookProxy                               string    `json:"WebhookProxy"`
	WebhookProxyAddr                           string    `json:"WebhookProxyAddr"`
	WebhookProxyUser                           string    `json:"WebhookProxyUser"`
	WebhookProxyPassword                       string    `json:"WebhookProxyPassword"`
	WebhookInsecureSkipVerify                  bool      `json:"WebhookInsecureSkipVerify"`
	WebHookTimeout                             int       `json:"WebHookTimeout"`
	RetryCount                                 int       `json:"RetryCount"`
	RetryInterval                              int       `json:"RetryInterval"`
	AutoAddPubAddrWhiteList                    bool      `json:"AutoAddPubAddrWhiteList"`
	Options                                    pfOptions `json:"Options"`
	LogLevel                                   int       `json:"LogLevel"`
	AccessLogMaxNum                            int       `json:"AccessLogMaxNum"`
	WebListShowLastLogMaxCount                 int       `json:"WebListShowLastLogMaxCount"`
	CallScript                                 bool      `json:"CallScript"`
	CallScriptContent                          string    `json:"CallScriptContent"`
}

type stunListItem struct {
	GroupKey                   string    `json:"GroupKey"`
	Key                        string    `json:"Key"`
	Name                       string    `json:"Name"`
	StunType                   string    `json:"StunType"`
	Enable                     bool      `json:"Enable"`
	DisablePortForward         bool      `json:"DisablePortForward"`
	LastLogs                   any       `json:"LastLogs"`
	StunLocalAddr              string    `json:"StunLocalAddr"`
	StunLocalPort              string    `json:"StunLocalPort"`
	TargetAddrList             []string  `json:"TargetAddrList"`
	PublicAddr                 string    `json:"PublicAddr"`
	PublicAddrInfo             string    `json:"PublicAddrInfo"`
	PublicAddrHistroy          []any     `json:"PublicAddrHistroy"`
	WebhookEnable              bool      `json:"WebhookEnable"`
	WebhookProxy               string    `json:"WebhookProxy"`
	WebhookCallTime            string    `json:"WebhookCallTime"`
	WebhookCallResult          bool      `json:"WebhookCallResult"`
	WebhookCallErrorMsg        string    `json:"WebhookCallErrorMsg"`
	WebhookCallHistroy         []any     `json:"WebhookCallHistroy"`
	GlobalWebhook              bool      `json:"GlobalWebhook"`
	GlobalWebhookCallTime      string    `json:"GlobalWebhookCallTime"`
	GlobalWebhookCallResult    bool      `json:"GlobalWebhookCallResult"`
	GlobalWebhookCallErrorMsg  string    `json:"GlobalWebhookCallErrorMsg"`
	GlobalWebhookCallHistroy   []any     `json:"GlobalWebhookCallHistroy"`
	Options                    pfOptions `json:"Options"`
}

type stunStats struct {
	TrafficIn              int64 `json:"TrafficIn"`
	TrafficOut             int64 `json:"TrafficOut"`
	TCPCurrentConnections  int64 `json:"TCPCurrentConnections"`
	UDPCurrentConnections  int64 `json:"UDPCurrentConnections"`
	DownloadBytesPerSecond int64 `json:"DownloadBytesPerSecond"`
	UploadBytesPerSecond   int64 `json:"UploadBytesPerSecond"`
	SpeedReady             bool  `json:"SpeedReady"`
	ForwardingActive       bool  `json:"ForwardingActive"`
}

type stunUDPClient struct {
	remote *net.UDPAddr
	up     *net.UDPConn
	last   int64
	closed bool
}

type stunRuntime struct {
	stopCh    chan struct{}
	ln        net.Listener
	pc        net.PacketConn
	mu        sync.Mutex
	closed    bool
	tcpConns  int64
	udpConns  int64
	byteIn    int64
	byteOut   int64
	publicAddr string
	publicInfo string
	publicHist []any
	tcpClients map[string]*stunUDPClient
	udpClients map[string]*stunUDPClient
	active     bool
	targetIdx  int
	webhookTime   string
	webhookOK     bool
	webhookErr    string
	webhookHist   []any
	globalTime    string
	globalOK      bool
	globalErr     string
	globalHist    []any
}

type stunManager struct {
	mu          sync.Mutex
	dir         string
	path        string
	cfg         stunConfigure
	rules       []*stunRule
	securityCfg map[string]any
	logs        map[string][]pfLogEntry
	runtimes    map[string]*stunRuntime
}

func loadDefaultStunConfigure() stunConfigure {
	var wrap struct {
		StunConfigure  *stunConfigure  `json:"StunConfigure"`
		SecurityConfig map[string]any  `json:"securityConfig"`
	}
	if b, err := embeddedData.ReadFile("data/stun_config.json"); err == nil {
		if json.Unmarshal(b, &wrap) == nil && wrap.StunConfigure != nil {
			return *wrap.StunConfigure
		}
	}
	return stunConfigure{EnableModule: true, ConfVer: 1}
}

func newStunManager(dataDir string) *stunManager {
	m := &stunManager{
		dir:         dataDir,
		path:        filepath.Join(dataDir, "lucky_stun.lkcf"),
		cfg:         loadDefaultStunConfigure(),
		securityCfg: map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
		logs:        map[string][]pfLogEntry{},
		runtimes:    map[string]*stunRuntime{},
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var wrap struct {
				RuleList       []*stunRule      `json:"StunRuleList"`
				Configure      *stunConfigure   `json:"StunConfigure"`
				SecurityConfig map[string]any   `json:"securityConfig"`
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
		if r.GroupKey == "" {
			r.GroupKey = "default"
		}
		normalizeStunRuleOptions(r)
		m.startRuleRuntimeLocked(r)
	}
	m.mu.Unlock()
	return m
}

func normalizeStunRuleOptions(r *stunRule) {
	if r.Options.UDPPacketSize <= 10 {
		r.Options.UDPPacketSize = 1500
	}
	if r.Options.SecurityGroupAccessMode == "" {
		r.Options.SecurityGroupAccessMode = "disabled"
	}
	if len(r.StunServerList) == 0 {
		r.StunServerList = nil
	}
	if len(r.TcpKeepAliveServerList) == 0 {
		r.TcpKeepAliveServerList = nil
	}
	if len(r.TargetAddressList) == 0 {
		r.TargetAddressList = nil
	}
	if len(r.WebhookHeaders) == 0 {
		r.WebhookHeaders = nil
	}
	if len(r.WebhookSuccessContent) == 0 {
		r.WebhookSuccessContent = nil
	}
}

func (m *stunManager) saveLocked() error {
	var list any
	if len(m.rules) > 0 {
		cp := make([]*stunRule, 0, len(m.rules))
		for _, r := range m.rules {
			c := *r
			cp = append(cp, &c)
		}
		list = cp
	}
	wrap := map[string]any{
		"StunRuleList":   list,
		"StunConfigure":  m.cfg,
		"securityConfig": m.securityCfg,
	}
	b, _ := json.MarshalIndent(wrap, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func (m *stunManager) findLocked(key string) (int, *stunRule) {
	for i, r := range m.rules {
		if r.Key == key {
			return i, r
		}
	}
	return -1, nil
}

func (m *stunManager) addLogLocked(r *stunRule, level, decision, content string) {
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

func (m *stunManager) validateStunRuleLocked(r *stunRule, isUpdate bool) (int, string) {
	if strings.TrimSpace(r.Name) == "" {
		return 1, "规则名称不能为空"
	}
	if r.StunListenType != "ip" && r.StunListenType != "networkInterface" {
		return 1, fmt.Sprintf("不支持的穿透通道方式[%s]", r.StunListenType)
	}
	if r.UPnP && r.NatPMP {
		return 1, "UPnP 和 NAT-PMP 不能同时启用"
	}
	if r.StunListenType == "networkInterface" {
		if strings.TrimSpace(r.SpecifyNetworkInterface) == "" {
			return 1, "指定网卡不能为空"
		}
		if _, err := stunResolveInterfaceIPv4(r.SpecifyNetworkInterface, r.NetworkInterfaceReg); err != nil {
			return 1, err.Error()
		}
	}
	if isUpdate {
		if _, old := m.findLocked(r.Key); old == nil {
			return 4, "ItemNotFoundForKey " + r.Key
		}
	}
	for i, old := range m.rules {
		if old.Name == r.Name && (!isUpdate || old.Key != r.Key) {
			_ = i
			return 4, "RuleNameExists"
		}
	}
	return 0, ""
}

func stunResolveInterfaceIPv4(name, pattern string) (string, error) {
	iface, err := net.InterfaceByName(strings.TrimSpace(name))
	if err != nil {
		return "", fmt.Errorf("指定网卡[%s]的 IP 匹配规则[%s]没有选出可用的 IPv4 地址", name, pattern)
	}
	var re *regexp.Regexp
	if strings.TrimSpace(pattern) != "" {
		re, err = regexp.Compile(pattern)
		if err != nil {
			return "", fmt.Errorf("指定网卡[%s]的 IP 匹配规则[%s]没有选出可用的 IPv4 地址", name, pattern)
		}
	}
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.To4() == nil {
			continue
		}
		if ip.IsLoopback() {
			continue
		}
		if re != nil && !re.MatchString(ip.String()) {
			continue
		}
		return ip.String(), nil
	}
	return "", fmt.Errorf("指定网卡[%s]的 IP 匹配规则[%s]没有选出可用的 IPv4 地址", name, pattern)
}

func (m *stunManager) stopRuleRuntimeLocked(r *stunRule) {
	rt, ok := m.runtimes[r.Key]
	if !ok || rt == nil {
		return
	}
	rt.mu.Lock()
	wasActive := rt.active
	if !rt.closed {
		rt.closed = true
		close(rt.stopCh)
		if rt.ln != nil {
			_ = rt.ln.Close()
		}
		if rt.pc != nil {
			_ = rt.pc.Close()
		}
		for _, c := range rt.tcpClients {
			if c.up != nil && !c.closed {
				c.closed = true
				_ = c.up.Close()
			}
		}
		for _, c := range rt.udpClients {
			if c.up != nil && !c.closed {
				c.closed = true
				_ = c.up.Close()
			}
		}
		rt.tcpClients = map[string]*stunUDPClient{}
		rt.udpClients = map[string]*stunUDPClient{}
	}
	rt.mu.Unlock()
	if wasActive {
		m.addLogLocked(r, "info", "", fmt.Sprintf("ForwardingServiceStopped [%s]", stunForwardLabel(r)))
	}
	delete(m.runtimes, r.Key)
}

func stunForwardLabel(r *stunRule) string {
	addr := fmt.Sprintf("%s:%d", r.ListenIP, r.ListenPort)
	target := ""
	if len(r.TargetAddressList) > 0 {
		target = fmt.Sprintf("[%s]:%d", r.TargetAddressList[0], r.TargetPort)
	} else {
		target = fmt.Sprintf("[]:%d", r.TargetPort)
	}
	return fmt.Sprintf("%s@%s ===> %s", r.StunType, addr, target)
}

func (m *stunManager) startRuleRuntimeLocked(r *stunRule) {
	m.stopRuleRuntimeLocked(r)
	if !m.cfg.EnableModule || !r.Enable {
		return
	}
	rt := &stunRuntime{
		stopCh:     make(chan struct{}),
		tcpClients: map[string]*stunUDPClient{},
		udpClients: map[string]*stunUDPClient{},
	}
	listenIP := r.ListenIP
	if r.StunListenType == "networkInterface" {
		ip, err := stunResolveInterfaceIPv4(r.SpecifyNetworkInterface, r.NetworkInterfaceReg)
		if err == nil {
			listenIP = ip
		}
	}
	if !r.DisablePortForward && r.ListenPort > 0 {
		addr := fmt.Sprintf(":%d", r.ListenPort)
		if listenIP != "" {
			addr = net.JoinHostPort(listenIP, strconv.Itoa(r.ListenPort))
		}
		switch r.StunType {
		case "tcp4", "tcp6", "tcp":
			network := "tcp"
			if r.StunType == "tcp4" {
				network = "tcp4"
			} else if r.StunType == "tcp6" {
				network = "tcp6"
			}
			ln, err := net.Listen(network, addr)
			if err != nil {
				m.addLogLocked(r, "error", "", fmt.Sprintf("ForwardingServiceEnabled failed: %v", err))
			} else {
				rt.ln = ln
				rt.active = true
				m.addLogLocked(r, "info", "", fmt.Sprintf("ForwardingServiceEnabled [%s]", stunForwardLabel(r)))
				go m.stunAcceptTCPLoop(r, rt, ln, addr)
			}
		case "udp4", "udp6", "udp":
			network := "udp"
			if r.StunType == "udp4" {
				network = "udp4"
			} else if r.StunType == "udp6" {
				network = "udp6"
			}
			pc, err := net.ListenPacket(network, addr)
			if err != nil {
				m.addLogLocked(r, "error", "", fmt.Sprintf("ForwardingServiceEnabled failed: %v", err))
			} else {
				rt.pc = pc
				rt.active = true
				m.addLogLocked(r, "info", "", fmt.Sprintf("ForwardingServiceEnabled [%s]", stunForwardLabel(r)))
				go m.stunReadUDPLoop(r, rt, pc, addr)
			}
		default:
			m.addLogLocked(r, "error", "", fmt.Sprintf("不支持的穿透通道方式[%s]", r.StunType))
		}
	}
	m.runtimes[r.Key] = rt
	go m.stunDiscoveryLoop(r, rt)
}

func (m *stunManager) stunServerListLocked(r *stunRule) []string {
	var list []string
	if r.UseGlobalStunServerList {
		list = m.cfg.GlobalStunServerList
	} else {
		list = r.StunServerList
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (m *stunManager) stunDiscoveryLoop(r *stunRule, rt *stunRuntime) {
	timeoutMs := r.StunTimeout
	if timeoutMs < 100 {
		timeoutMs = 3000
	}
	heartbeatMs := r.StunHeartbeatInterval
	if heartbeatMs < 100 {
		heartbeatMs = 2300
	}
	retryMs := r.StunRetryInterval
	if retryMs < 100 {
		retryMs = 3000
	}
	first := true
	for {
		select {
		case <-rt.stopCh:
			return
		default:
		}
		m.mu.Lock()
		servers := m.stunServerListLocked(r)
		m.mu.Unlock()
		if len(servers) == 0 {
			select {
			case <-rt.stopCh:
				return
			case <-time.After(time.Duration(heartbeatMs) * time.Millisecond):
			}
			continue
		}
		server := servers[0]
		if first {
			m.mu.Lock()
			m.addLogLocked(r, "info", "", "当前 STUN 服务器："+server)
			m.mu.Unlock()
			first = false
		}
		addr, err := stunQuery(server, r.StunType, time.Duration(timeoutMs)*time.Millisecond)
		if err != nil {
			m.mu.Lock()
			msg := "STUN 公网地址查询失败：" + err.Error()
			if strings.Contains(err.Error(), "timeout") {
				msg = "STUN 公网地址查询失败：stun get publicAddr timeout"
			}
			m.addLogLocked(r, "error", "", msg)
			m.mu.Unlock()
			select {
			case <-rt.stopCh:
				return
			case <-time.After(time.Duration(retryMs) * time.Millisecond):
			}
			continue
		}
		rt.mu.Lock()
		old := rt.publicAddr
		changed := old != addr
		rt.publicAddr = addr
		rt.publicInfo = stunForwardLabel(r)
		if changed {
			rt.publicHist = append([]any{map[string]any{"Time": time.Now().Format("2006/01/02 15:04:05"), "PublicAddr": addr}}, rt.publicHist...)
			if len(rt.publicHist) > 20 {
				rt.publicHist = rt.publicHist[:20]
			}
		}
		rt.mu.Unlock()
		if changed {
			m.mu.Lock()
			m.addLogLocked(r, "info", "", "STUN 公网地址更新："+addr)
			m.mu.Unlock()
			stunInvokeWebhook(r, rt, addr, old)
		}
		select {
		case <-rt.stopCh:
			return
		case <-time.After(time.Duration(heartbeatMs) * time.Millisecond):
		}
	}
}

func stunInvokeWebhook(r *stunRule, rt *stunRuntime, newAddr, oldAddr string) {
	method := strings.ToUpper(strings.TrimSpace(r.WebhookMethod))
	url := strings.TrimSpace(r.WebhookURL)
	if !r.WebhookEnable || method == "" || url == "" {
		return
	}
	if r.WebhookOnlyAddrChange && oldAddr == "" {
		// still fire on first acquisition in restored implementation
	}
	body := strings.ReplaceAll(r.WebhookRequestBody, "{publicAddr}", newAddr)
	body = strings.ReplaceAll(body, "{PublicAddr}", newAddr)
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	ts := time.Now().Format("2006/01/02 15:04:05")
	ok := false
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	} else {
		for _, h := range r.WebhookHeaders {
			if k, v, found := strings.Cut(h, ":"); found {
				req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		timeout := 5 * time.Second
		if r.WebHookTimeout > 0 {
			timeout = time.Duration(r.WebHookTimeout) * time.Second
		}
		resp, derr := (&http.Client{Timeout: timeout}).Do(req)
		if derr != nil {
			errMsg = derr.Error()
		} else {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			ok = true
			if !r.WebhookDisableCallbackSuccessContentCheck && len(r.WebhookSuccessContent) > 0 {
				match := false
				for _, want := range r.WebhookSuccessContent {
					if strings.Contains(string(b), want) {
						match = true
						break
					}
				}
				if !match {
					ok = false
					errMsg = "success content check failed"
				}
			}
		}
	}
	rt.mu.Lock()
	rt.webhookTime = ts
	rt.webhookOK = ok
	rt.webhookErr = errMsg
	rt.webhookHist = append([]any{map[string]any{"Time": ts, "PublicAddr": newAddr, "Result": ok, "ErrorMsg": errMsg}}, rt.webhookHist...)
	if len(rt.webhookHist) > 20 {
		rt.webhookHist = rt.webhookHist[:20]
	}
	rt.mu.Unlock()
}

// ---- STUN wire protocol ----

func stunQuery(server, stunType string, timeout time.Duration) (string, error) {
	useTCP := strings.HasPrefix(stunType, "tcp")
	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], 0x0001)
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	_, _ = rand.Read(req[8:20])
	if useTCP {
		conn, err := net.DialTimeout("tcp", server, timeout)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return "", fmt.Errorf("timeout")
			}
			return "", err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(req[:]); err != nil {
			return "", err
		}
		hdr := make([]byte, 20)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return "", fmt.Errorf("timeout")
			}
			return "", err
		}
		if binary.BigEndian.Uint16(hdr[0:2]) != 0x0101 {
			return "", fmt.Errorf("invalid stun response")
		}
		mlen := int(binary.BigEndian.Uint16(hdr[2:4]))
		body := make([]byte, mlen)
		if mlen > 0 {
			if _, err := io.ReadFull(conn, body); err != nil {
				return "", err
			}
		}
		return stunParseMapped(hdr, body)
	}
	conn, err := net.DialTimeout("udp", server, timeout)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return "", fmt.Errorf("timeout")
		}
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(req[:]); err != nil {
		return "", err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return "", fmt.Errorf("timeout")
		}
		return "", err
	}
	if n < 20 {
		return "", fmt.Errorf("invalid stun response")
	}
	if binary.BigEndian.Uint16(buf[0:2]) != 0x0101 {
		return "", fmt.Errorf("invalid stun response")
	}
	mlen := int(binary.BigEndian.Uint16(buf[2:4]))
	if 20+mlen > n {
		mlen = n - 20
	}
	return stunParseMapped(buf[0:20], buf[20:20+mlen])
}

func stunParseMapped(hdr, body []byte) (string, error) {
	magic := binary.BigEndian.Uint32(hdr[4:8])
	tid := hdr[8:20]
	for off := 0; off+4 <= len(body); {
		atyp := binary.BigEndian.Uint16(body[off : off+2])
		alen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+alen > len(body) {
			break
		}
		val := body[off : off+alen]
		off += alen
		if off%4 != 0 {
			off += 4 - off%4
		}
		if (atyp == 0x0020 || atyp == 0x0001) && len(val) >= 8 {
			family := val[1]
			port := binary.BigEndian.Uint16(val[2:4])
			if atyp == 0x0020 {
				port ^= uint16(magic >> 16)
			}
			if family == 0x01 && len(val) >= 8 {
				ip := make(net.IP, 4)
				copy(ip, val[4:8])
				if atyp == 0x0020 {
					mc := make([]byte, 4)
					binary.BigEndian.PutUint32(mc, magic)
					for i := 0; i < 4; i++ {
						ip[i] ^= mc[i]
					}
				}
				return fmt.Sprintf("%s:%d", ip.String(), port), nil
			}
			if family == 0x02 && len(val) >= 20 {
				ip := make(net.IP, 16)
				copy(ip, val[4:20])
				if atyp == 0x0020 {
					mc := make([]byte, 16)
					binary.BigEndian.PutUint32(mc[0:4], magic)
					copy(mc[4:], tid)
					for i := 0; i < 16; i++ {
						ip[i] ^= mc[i]
					}
				}
				return fmt.Sprintf("[%s]:%d", ip.String(), port), nil
			}
		}
	}
	return "", fmt.Errorf("no mapped address in stun response")
}

// ---- forwarding data plane (TCP/UDP) ----

func (m *stunManager) stunPickTarget(r *stunRule, rr int) (string, string) {
	if len(r.TargetAddressList) == 0 || r.TargetPort == 0 {
		return "", ""
	}
	addr := strings.TrimSpace(r.TargetAddressList[rr%len(r.TargetAddressList)])
	if addr == "" {
		return "", ""
	}
	return addr, strconv.Itoa(r.TargetPort)
}

func (m *stunManager) stunAcceptTCPLoop(r *stunRule, rt *stunRuntime, ln net.Listener, addr string) {
	rr := 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		idx := rr
		rr++
		go m.stunHandleTCPConn(r, rt, conn, addr, idx)
	}
}

func (m *stunManager) stunHandleTCPConn(r *stunRule, rt *stunRuntime, client net.Conn, addr string, rr int) {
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
	targetAddr, targetPort := m.stunPickTarget(r, rr)
	if targetAddr == "" {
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

func (m *stunManager) stunReadUDPLoop(r *stunRule, rt *stunRuntime, pc net.PacketConn, addr string) {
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
		var newClient *stunUDPClient
		var allowedMsg string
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
				rt.mu.Unlock()
				m.mu.Lock()
				m.addLogLocked(r, "warn", "blocked", fmt.Sprintf("udp@%s 已达到会话限制：maximum number of single-port UDP sessions exceeded [%d]", addr, maxSessions))
				m.mu.Unlock()
				continue
			}
			targetAddr, targetPort := m.stunPickTarget(r, len(rt.udpClients))
			if targetAddr == "" {
				rt.mu.Unlock()
				continue
			}
			uaddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(targetAddr, targetPort))
			if err != nil {
				rt.mu.Unlock()
				continue
			}
			u, err := net.DialUDP("udp", nil, uaddr)
			if err != nil {
				rt.mu.Unlock()
				m.mu.Lock()
				m.addLogLocked(r, "warn", "blocked", fmt.Sprintf("udp@%s 的客户端 %s 连接目标失败：%v", addr, key, err))
				m.mu.Unlock()
				continue
			}
			cl = &stunUDPClient{remote: remAddr, up: u, last: time.Now().UnixMilli()}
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
			go m.stunUDPSessionReader(r, rt, pc, newClient, key)
		}
		if up != nil {
			if _, werr := up.Write(buf[:n]); werr == nil {
				atomic.AddInt64(&rt.byteOut, int64(n))
			}
		}
	}
}

func (m *stunManager) stunUDPSessionReader(r *stunRule, rt *stunRuntime, pc net.PacketConn, cl *stunUDPClient, key string) {
	buf := make([]byte, 65535)
	timeout := r.Options.UDPSessionTimeout
	if timeout <= 0 {
		timeout = 30000
	}
	// UDPSessionTimeout is expressed in milliseconds by the UI.
	for {
		_ = cl.up.SetReadDeadline(time.Now().Add(time.Duration(timeout) * time.Millisecond))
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
// STUN HTTP API
// ---------------------------------------------------------------------------

func (m *stunManager) handle(w http.ResponseWriter, r *http.Request, p string) {
	switch {
	case p == "/api/stunrulelist":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleStunList(w)
	case p == "/api/stun/configure":
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			cfg := m.cfg
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"configure": cfg, "ret": 0})
		case http.MethodPut:
			m.handleStunConfigurePut(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
	case p == "/api/stunrulelist_lite":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleStunListLite(w)
	case p == "/api/stunrule/webhooktest":
		if r.Method != http.MethodPost {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleStunWebhookTest(w, r)
	case p == "/api/stunrule/enable":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleStunEnable(w, r)
	case p == "/api/stunrule":
		switch r.Method {
		case http.MethodPost:
			m.handleStunAdd(w, r)
		case http.MethodPut:
			m.handleStunUpdate(w, r)
		case http.MethodDelete:
			m.handleStunDelete(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
	case p == "/api/stun/ruleorderadjustment":
		if r.Method == http.MethodPut {
			m.handleStunOrder(w, r)
			return
		}
		if r.Method == http.MethodGet {
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey ruleorderadjustment", "ret": 1})
			return
		}
		writePlain(w, http.StatusNotFound, "Are you ok？")
	case strings.HasPrefix(p, "/api/stun/"):
		rest := strings.TrimPrefix(p, "/api/stun/")
		if strings.HasSuffix(rest, "/logs") {
			if r.Method != http.MethodGet {
				writePlain(w, http.StatusNotFound, "Are you ok？")
				return
			}
			m.handleStunLogs(w, r, strings.TrimSuffix(rest, "/logs"))
			return
		}
		if r.Method != http.MethodGet || strings.Contains(rest, "/") {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleStunDetail(w, rest)
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func stunLocalAddr(r *stunRule) string {
	return fmt.Sprintf("%s:%d", r.ListenIP, r.ListenPort)
}

func stunTargetAddrList(r *stunRule) []string {
	if len(r.TargetAddressList) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.TargetAddressList))
	for _, a := range r.TargetAddressList {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		out = append(out, net.JoinHostPort(a, strconv.Itoa(r.TargetPort)))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (m *stunManager) stunStatsLocked(key string) stunStats {
	st := stunStats{}
	if rt, ok := m.runtimes[key]; ok && rt != nil {
		st.TrafficIn = atomic.LoadInt64(&rt.byteIn)
		st.TrafficOut = atomic.LoadInt64(&rt.byteOut)
		st.TCPCurrentConnections = atomic.LoadInt64(&rt.tcpConns)
		rt.mu.Lock()
		st.UDPCurrentConnections = int64(len(rt.udpClients))
		st.ForwardingActive = rt.active
		rt.mu.Unlock()
	}
	return st
}

func (m *stunManager) handleStunList(w http.ResponseWriter) {
	m.mu.Lock()
	var list any
	stats := map[string]stunStats{}
	if len(m.rules) > 0 {
		items := make([]stunListItem, 0, len(m.rules))
		for _, r := range m.rules {
			item := stunListItem{
				GroupKey: "default", Key: r.Key, Name: r.Name, StunType: r.StunType,
				Enable: r.Enable, DisablePortForward: r.DisablePortForward,
				StunLocalAddr: stunLocalAddr(r), StunLocalPort: strconv.Itoa(r.ListenPort),
				TargetAddrList: stunTargetAddrList(r),
				WebhookEnable: r.WebhookEnable, WebhookProxy: r.WebhookProxy,
				GlobalWebhook: r.GlobalWebhook, Options: r.Options,
			}
			if rt, ok := m.runtimes[r.Key]; ok && rt != nil {
				rt.mu.Lock()
				item.PublicAddr = rt.publicAddr
				item.PublicAddrInfo = rt.publicInfo
				if len(rt.publicHist) > 0 {
					item.PublicAddrHistroy = rt.publicHist
				}
				item.WebhookCallTime = rt.webhookTime
				item.WebhookCallResult = rt.webhookOK
				item.WebhookCallErrorMsg = rt.webhookErr
				if len(rt.webhookHist) > 0 {
					item.WebhookCallHistroy = rt.webhookHist
				}
				item.GlobalWebhookCallTime = rt.globalTime
				item.GlobalWebhookCallResult = rt.globalOK
				item.GlobalWebhookCallErrorMsg = rt.globalErr
				if len(rt.globalHist) > 0 {
					item.GlobalWebhookCallHistroy = rt.globalHist
				}
				rt.mu.Unlock()
			}
			items = append(items, item)
			stats[r.Key] = m.stunStatsLocked(r.Key)
		}
		list = items
	}
	rev := stunGroupRevision(m.rules)
	moduleEnable := m.cfg.EnableModule
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"ModuleEnable":  moduleEnable,
		"groupError":    "",
		"groupRevision": rev,
		"groups":        []any{map[string]any{"Key": "default", "Name": "", "Collapsed": false}},
		"list":          list,
		"ret":           0,
		"statistics":    stats,
	})
}

func stunGroupRevision(rules []*stunRule) string {
	h := sha256.New()
	for _, r := range rules {
		b, _ := json.Marshal(r)
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (m *stunManager) handleStunListLite(w http.ResponseWriter) {
	m.mu.Lock()
	var list any
	if len(m.rules) > 0 {
		items := make([]map[string]any, 0, len(m.rules))
		for _, r := range m.rules {
			items = append(items, map[string]any{"Name": r.Name, "Key": r.Key})
		}
		list = items
	}
	moduleEnable := m.cfg.EnableModule
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ModuleEnable": moduleEnable, "list": list, "ret": 0})
}

func (m *stunManager) handleStunDetail(w http.ResponseWriter, key string) {
	m.mu.Lock()
	_, r := m.findLocked(key)
	if r == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	detail := stunDetailRule{
		Name: r.Name, Key: r.Key, Enable: r.Enable, DiaglogShowMode: r.DiaglogShowMode,
		StunType: r.StunType, UseGlobalStunServerList: r.UseGlobalStunServerList,
		StunServerList: r.StunServerList, TcpKeepAliveServerList: r.TcpKeepAliveServerList,
		StunListenType: r.StunListenType, SpecifyNetworkInterface: r.SpecifyNetworkInterface,
		NetworkInterfaceReg: r.NetworkInterfaceReg, ListenIP: r.ListenIP, ListenPort: r.ListenPort,
		AutoOptionsFirewall: r.AutoOptionsFirewall, DisableStunAvalidCheck: r.DisableStunAvalidCheck,
		DisablePortForward: r.DisablePortForward, TargetAddressList: r.TargetAddressList, TargetPort: r.TargetPort,
		NatPMP: r.NatPMP, UPnP: r.UPnP, UPnPGawayIP: r.UPnPGawayIP, UPnPLocalPort: r.UPnPLocalPort,
		UPnpLocalHost: r.UPnpLocalHost, UPnPInternalClientIP: r.UPnPInternalClientIP,
		UpnPDiyControlAPIUrl: r.UpnPDiyControlAPIUrl, NatPMPGateway: r.NatPMPGateway,
		StunHeartbeatInterval: r.StunHeartbeatInterval, StunTimeout: r.StunTimeout,
		StunRetryInterval: r.StunRetryInterval, StunAutoRetry: r.StunAutoRetry,
		GlobalWebhook: r.GlobalWebhook, WebhookEnable: r.WebhookEnable,
		WebhookOnlyAddrChange: r.WebhookOnlyAddrChange, WebhookURL: r.WebhookURL,
		WebhookMethod: r.WebhookMethod, WebhookHeaders: r.WebhookHeaders,
		WebhookRequestBody: r.WebhookRequestBody,
		WebhookDisableCallbackSuccessContentCheck: r.WebhookDisableCallbackSuccessContentCheck,
		WebhookSuccessContent: r.WebhookSuccessContent, WebhookNetworkType: r.WebhookNetworkType,
		WebhookLocalAddr: r.WebhookLocalAddr, WebhookProxy: r.WebhookProxy,
		WebhookProxyAddr: r.WebhookProxyAddr, WebhookProxyUser: r.WebhookProxyUser,
		WebhookProxyPassword: r.WebhookProxyPassword, WebhookInsecureSkipVerify: r.WebhookInsecureSkipVerify,
		WebHookTimeout: r.WebHookTimeout, RetryCount: r.RetryCount, RetryInterval: r.RetryInterval,
		AutoAddPubAddrWhiteList: r.AutoAddPubAddrWhiteList, Options: r.Options,
		LogLevel: r.LogLevel, AccessLogMaxNum: r.AccessLogMaxNum,
		WebListShowLastLogMaxCount: r.WebListShowLastLogMaxCount,
		CallScript: r.CallScript, CallScriptContent: r.CallScriptContent,
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0, "rule": detail})
}

func stunDecodeRule(r *http.Request) (*stunRule, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var rule stunRule
	if err := json.Unmarshal(body, &rule); err != nil {
		return nil, err
	}
	return &rule, nil
}

func (m *stunManager) handleStunAdd(w http.ResponseWriter, r *http.Request) {
	in, err := stunDecodeRule(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	if code, msg := m.validateStunRuleLocked(in, false); code != 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": code})
		return
	}
	normalizeStunRuleOptions(in)
	in.GroupKey = "default"
	in.Key = storageRandomKey(16)
	m.logs[in.Key] = []pfLogEntry{}
	m.rules = append(m.rules, in)
	m.startRuleRuntimeLocked(in)
	_ = m.saveLocked()
	memMax := in.AccessLogMaxNum
	if memMax <= 0 {
		memMax = 1
	}
	resp := map[string]any{
		"key": in.Key,
		"logSettingsExpected": map[string]any{
			"localEnabled": false, "locationKey": "", "memoryMaxEntries": memMax,
			"retentionDays": 0, "archiveEnabled": false, "status": "active",
		},
		"ret": 0,
	}
	m.mu.Unlock()
	writeJSON(w, 200, resp)
}

func (m *stunManager) handleStunUpdate(w http.ResponseWriter, r *http.Request) {
	in, err := stunDecodeRule(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	if code, msg := m.validateStunRuleLocked(in, true); code != 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": code})
		return
	}
	idx, old := m.findLocked(in.Key)
	normalizeStunRuleOptions(in)
	in.GroupKey = "default"
	in.Key = old.Key
	m.rules[idx] = in
	m.startRuleRuntimeLocked(in)
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"key": in.Key, "ret": 0})
}

func (m *stunManager) handleStunDelete(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	m.mu.Lock()
	idx, rule := m.findLocked(key)
	if rule == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	m.stopRuleRuntimeLocked(rule)
	m.rules = append(m.rules[:idx], m.rules[idx+1:]...)
	delete(m.logs, key)
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *stunManager) handleStunEnable(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	enable := strings.EqualFold(r.URL.Query().Get("enable"), "true") || r.URL.Query().Get("enable") == "1"
	m.mu.Lock()
	_, rule := m.findLocked(key)
	if rule == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "开关穿透规则出错:ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	rule.Enable = enable
	m.startRuleRuntimeLocked(rule)
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *stunManager) handleStunConfigurePut(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	var cfg stunConfigure
	if err := json.Unmarshal(body, &cfg); err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	if len(cfg.WebhookHeaders) == 0 {
		cfg.WebhookHeaders = nil
	}
	if len(cfg.WebhookSuccessContent) == 0 {
		cfg.WebhookSuccessContent = nil
	}
	m.mu.Lock()
	m.cfg = cfg
	for _, rule := range m.rules {
		m.startRuleRuntimeLocked(rule)
	}
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *stunManager) handleStunOrder(w http.ResponseWriter, r *http.Request) {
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
	byKey := map[string]*stunRule{}
	for _, rule := range m.rules {
		byKey[rule.Key] = rule
	}
	seen := map[string]bool{}
	newRules := make([]*stunRule, 0, len(list))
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

func (m *stunManager) handleStunLogs(w http.ResponseWriter, r *http.Request, key string) {
	page := 1
	if v, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && v > 0 {
		page = v
	}
	pageSize := 20
	if v, err := strconv.Atoi(r.URL.Query().Get("pageSize")); err == nil && v > 0 {
		pageSize = v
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
	if start >= 0 && start < total {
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

func (m *stunManager) handleStunWebhookTest(w http.ResponseWriter, r *http.Request) {
	body, _ := readBodyMap(r)
	method := strings.ToUpper(strings.TrimSpace(stringField(body, "WebhookMethod")))
	if method == "" {
		writeJSON(w, 200, map[string]any{"Response": "", "msg": "UnsupportMethod ", "ret": 0})
		return
	}
	u := strings.TrimSpace(stringField(body, "WebhookURL"))
	if u == "" {
		writeJSON(w, 200, map[string]any{"Response": "", "msg": "WebhookURL 不能为空", "ret": 1})
		return
	}
	reqBody := stringField(body, "WebhookRequestBody")
	req, err := http.NewRequest(method, u, strings.NewReader(reqBody))
	if err != nil {
		writeJSON(w, 200, map[string]any{"Response": "", "msg": err.Error(), "ret": 0})
		return
	}
	if raw, ok := body["WebhookHeaders"]; ok {
		switch h := raw.(type) {
		case []any:
			for _, line := range h {
				if k, v, ok := strings.Cut(fmt.Sprint(line), ":"); ok {
					req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
				}
			}
		case map[string]any:
			for k, v := range h {
				req.Header.Set(k, fmt.Sprint(v))
			}
		}
	}
	if reqBody != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	timeout := 5 * time.Second
	if v := numField(body, "WebHookTimeout", 0); v > 0 && v <= 120 {
		timeout = time.Duration(v) * time.Second
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		writeJSON(w, 200, map[string]any{"Response": "", "msg": "NetworkCallApiFailure " + err.Error(), "ret": 0})
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	writeJSON(w, 200, map[string]any{"Response": string(b), "msg": "", "ret": 0})
}
