package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func rpListenNetwork(rule *rpRuleConfig) (string, string) {
	netw := rule.Network
	if netw == "" {
		netw = "tcp"
	}
	host := strings.TrimSpace(rule.ListenIP)
	if host != "" {
		ip := net.ParseIP(host)
		if ip != nil {
			if ip.To4() != nil {
				return "tcp4", net.JoinHostPort(host, strconv.Itoa(rule.ListenPort))
			}
			return "tcp6", net.JoinHostPort(host, strconv.Itoa(rule.ListenPort))
		}
		return "tcp", net.JoinHostPort(host, strconv.Itoa(rule.ListenPort))
	}
	switch netw {
	case "tcp4":
		return "tcp4", ":" + strconv.Itoa(rule.ListenPort)
	case "tcp6":
		// Prefer dual-stack "tcp" when listening on all interfaces so IPv4 clients work too.
		return "tcp", ":" + strconv.Itoa(rule.ListenPort)
	case "unix":
		return "unix", fmt.Sprintf("/tmp/lucky-%s.sock", rule.Key)
	default:
		return "tcp", ":" + strconv.Itoa(rule.ListenPort)
	}
}

func (m *reverseproxyManager) reconcileListenersLocked() {
	desired := map[string]*rpListener{}
	for _, raw := range m.rules {
		rule := rpBuildRuleConfig(raw)
		if !rule.Enable || rule.ListenPort <= 0 || rule.ListenPort > 65535 {
			continue
		}
		sig := fmt.Sprintf("%s|%s|%d|%v|%d", rule.Network, rule.ListenIP, rule.ListenPort, rule.EnableTLS, rule.TLSMinVersion)
		if !rule.EnableTLS && m.rpRawEligible(m.runtime.byKey[rule.Key]) {
			sig = "raw|" + sig + "|" + rpRuleVersion(raw)
		}
		desired[rule.Key] = &rpListener{
			ruleKey: rule.Key, sig: sig, port: rule.ListenPort, network: rule.Network,
			listenIP: rule.ListenIP, enableTLS: rule.EnableTLS,
		}
	}
	// Stop removed/changed listeners.
	for key, cur := range m.listeners {
		des, ok := desired[key]
		if ok && des.sig == cur.sig {
			continue
		}
		if cur.raw != nil {
			_ = cur.raw.Close()
		}
		if cur.srv != nil {
			_ = cur.srv.Close()
		}
		if cur.ln != nil {
			_ = cur.ln.Close()
		}
		ruleName := key
		if idx := m.findRuleLocked(key); idx >= 0 {
			ruleName = stringField(m.rules[idx], "RuleName")
		}
		proto := "http"
		if cur.enableTLS {
			proto = "https"
		}
		m.addLogLocked("info", fmt.Sprintf("Web 服务主规则 %s 的 %s 服务已停止：%s :%d", ruleName, proto, rpDisplayNetwork(cur.network), cur.port))
		delete(m.listeners, key)
	}
	// Start new/changed listeners.
	for key, des := range desired {
		if cur, ok := m.listeners[key]; ok && cur.sig == des.sig {
			continue
		}
		idx := m.findRuleLocked(key)
		if idx < 0 {
			continue
		}
		ruleRaw := m.rules[idx]
		rule := m.runtime.byKey[key]
		if rule == nil {
			rule = rpBuildRuleConfig(ruleRaw)
		}
		netw, addr := rpListenNetwork(rule)
		ln, err := net.Listen(netw, addr)
		if err != nil {
			msg := fmt.Sprintf("Web 服务主规则 %s 的 %s 服务启动失败：%v", rule.Name, rpProtoName(rule.EnableTLS), err)
			m.addLogLocked("error", msg)
			m.ruleMessages[key] = err.Error()
			continue
		}
		actual := ln
		if rule.EnableTLS {
			tlsCfg := m.rpTLSConfig(rule)
			actual = tls.NewListener(ln, tlsCfg)
		}
		var srv *http.Server
		var rawSrv *rpRawServer
		if !rule.EnableTLS && m.rpRawEligible(rule) {
			rawSrv = newRPRawServer(m, rule, ln)
		} else {
			srv = &http.Server{
				Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.handleProxyRequest(w, r, key) }),
				ReadHeaderTimeout: 30 * time.Second,
			}
		}
		l := &rpListener{
			ruleKey: key, sig: des.sig, port: rule.ListenPort, network: rule.Network,
			listenIP: rule.ListenIP, enableTLS: rule.EnableTLS, ln: actual, srv: srv, raw: rawSrv,
		}
		m.listeners[key] = l
		delete(m.ruleMessages, key)
		m.addLogLocked("info", fmt.Sprintf("Web 服务主规则 %s 的 %s 服务已启动：%s :%d", rule.Name, rpProtoName(rule.EnableTLS), rpDisplayNetwork(rule.Network), rule.ListenPort))
		go func(l *rpListener, ruleName string, proto string, netName string) {
			var err error
			if l.raw != nil {
				err = l.raw.Serve()
			} else {
				err = l.srv.Serve(l.ln)
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				m.mu.Lock()
				m.addLogLocked("error", fmt.Sprintf("Web 服务主规则 %s 的 %s 服务异常停止：%s :%d：%v", ruleName, proto, netName, l.port, err))
				m.mu.Unlock()
			}
		}(l, rule.Name, rpProtoName(rule.EnableTLS), rpDisplayNetwork(rule.Network))
	}
}

func rpDisplayNetwork(netw string) string {
	if netw == "" {
		return "tcp"
	}
	return netw
}

func rpProtoName(tlsOn bool) string {
	if tlsOn {
		return "https"
	}
	return "http"
}

func (m *reverseproxyManager) rpTLSConfig(rule *rpRuleConfig) *tls.Config {
	minVer := uint16(tls.VersionTLS12)
	switch rule.TLSMinVersion {
	case 1:
		minVer = tls.VersionTLS10
	case 2:
		minVer = tls.VersionTLS11
	case 3:
		minVer = tls.VersionTLS12
	case 4:
		minVer = tls.VersionTLS13
	}
	cfg := &tls.Config{
		MinVersion: minVer,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cert := m.pickSSLCertificate(hello.ServerName); cert != nil {
				return cert, nil
			}
			cert, err := generateSelfSignedCert()
			if err != nil {
				return nil, err
			}
			return &cert, nil
		},
	}
	return cfg
}

func (m *reverseproxyManager) pickSSLCertificate(sni string) *tls.Certificate {
	if m.ssl == nil {
		return nil
	}
	m.ssl.mu.Lock()
	defer m.ssl.mu.Unlock()
	var chosen *sslCertificate
	if m.ssl.settings.DefaultCertificateKey != "" {
		for _, c := range m.ssl.certs {
			if c.Key == m.ssl.settings.DefaultCertificateKey && c.Enable {
				chosen = c
				break
			}
		}
	}
	if chosen == nil && sni != "" {
		host := strings.ToLower(strings.TrimSuffix(sni, "."))
		for _, c := range m.ssl.certs {
			if !c.Enable || c.CertsInfo == nil {
				continue
			}
			for _, d := range c.CertsInfo.Domains {
				d = strings.ToLower(d)
				if d == host || (strings.HasPrefix(d, "*.") && strings.HasSuffix(host, d[1:])) {
					chosen = c
					break
				}
			}
			if chosen != nil {
				break
			}
		}
	}
	if chosen == nil {
		for _, c := range m.ssl.certs {
			if c.Enable && c.CertBase64 != "" && c.KeyBase64 != "" {
				chosen = c
				break
			}
		}
	}
	if chosen == nil {
		return nil
	}
	certPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(chosen.CertBase64))
	if err != nil {
		return nil
	}
	keyPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(chosen.KeyBase64))
	if err != nil {
		return nil
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil
	}
	return &cert
}

// ---------- request routing ----------

func (m *reverseproxyManager) handleProxyRequest(w http.ResponseWriter, r *http.Request, ruleKey string) {
	rt := m.runtimePtr.Load()
	if rt == nil {
		m.mu.Lock()
		rt = m.runtime
		m.mu.Unlock()
	}
	if rt == nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	rule := rt.byKey[ruleKey]
	if rule == nil || !rule.Enable {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	proxy, prefix := rpSelectProxy(rule, r)
	if proxy == nil {
		m.writeErrorResponse(w, rt, "", http.StatusNotFound, r.URL.Path, rpClientIP(r), false, false)
		return
	}

	clientIP := rpClientIP(r)
	// Global and per-proxy User-Agent filtering.
	if rt.globalUAHasFilter {
		if blocked, ok := rpUABlocked(rt.globalUA, r.UserAgent()); ok && blocked {
			m.writeErrorResponse(w, rt, proxy.ErrorResponseGroup, http.StatusForbidden, r.URL.Path, clientIP, false, false)
			return
		}
	}
	if len(proxy.UserAgentfilter) > 0 || len(proxy.UserAgentRegex) > 0 {
		mode := proxy.SafeUserAgentMode
		if mode == "" {
			mode = "blacklist"
		}
		filter := map[string]any{
			"SafeUserAgentMode": mode,
			"UserAgentfilter":   rpToAnySlice(proxy.UserAgentfilter),
			"UserAgentRegex":    rpToAnySlice(proxy.UserAgentRegex),
		}
		if blocked, ok := rpUABlocked(filter, r.UserAgent()); ok && blocked {
			m.writeErrorResponse(w, rt, proxy.ErrorResponseGroup, http.StatusForbidden, r.URL.Path, clientIP, false, false)
			return
		}
	}
	if proxy.EnableBasicAuth && !rpBasicAuthOK(proxy, r) {
		h := w.Header()
		h.Set("WWW-Authenticate", `Basic realm="Authorization Required"`)
		h.Set("Cache-Control", "private, no-store")
		h.Set("CDN-Cache-Control", "no-store")
		h.Set("Expires", "0")
		h.Set("Pragma", "no-cache")
		h.Set("Surrogate-Control", "no-store")
		h.Set("Vary", "Cookie, Authorization")
		w.WriteHeader(http.StatusUnauthorized)
		m.recordProxyResult(ruleKey, proxy, r, http.StatusUnauthorized, 0, 0, "", "unauthorized", 0)
		return
	}
	if proxy.WebAuth && strings.HasPrefix(r.URL.Path, proxy.WebAuthPathPrefix) && rpIsBrowserUA(r.UserAgent()) {
		h := w.Header()
		h.Set("Cache-Control", "private, no-store")
		h.Set("Vary", "Cookie, Authorization")
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Lucky WebAuth</title></head><body><h1>WebAuth</h1></body></html>"))
		m.recordProxyResult(ruleKey, proxy, r, http.StatusOK, 0, 0, "", "", 0)
		return
	}
	if proxy.WebAuth && !rpWebAuthOK(proxy, r) {
		h := w.Header()
		h.Set("Cache-Control", "private, no-store")
		h.Set("Vary", "Cookie, Authorization")
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"web_auth_required"}`))
		m.recordProxyResult(ruleKey, proxy, r, http.StatusForbidden, 0, 0, "", "web_auth_required", 0)
		return
	}

	// Fast path: ordinary HTTP/1.1 requests on rules with compiled targets use
	// direct RoundTrip and avoid httputil.ReverseProxy per-request construction.
	if proxy.fast != nil && proxy.fast.ready {
		target, err := rpPickProxyTargetFast(proxy, clientIP)
		if err != nil {
			m.writeErrorResponse(w, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, r.URL.Path, clientIP, false, false)
			m.recordProxyResult(ruleKey, proxy, r, http.StatusBadGateway, 0, 0, "", err.Error(), 0)
			return
		}
		if rpNeedsLegacyProxy(r) {
			targetURL := &url.URL{Scheme: target.scheme, Host: target.host, Path: target.path, RawQuery: target.rawQuery}
			m.serveProxyLegacy(w, r, rt, ruleKey, proxy, prefix, target.raw, targetURL, clientIP)
			return
		}
		statsNeeded := !rule.DisableStatistics || proxy.EnableAccessLog
		var start time.Time
		if statsNeeded {
			start = time.Now()
		}
		status, bytesOut, pErr := m.serveProxyFast(w, r, proxy, prefix, target, clientIP)
		if pErr != nil {
			m.writeErrorResponse(w, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, r.URL.Path, clientIP, false, false)
			errMsg := pErr.Error()
			if statsNeeded {
				m.recordProxyResult(ruleKey, proxy, r, http.StatusBadGateway, rpRequestBytesIn(r), bytesOut, target.raw, errMsg, time.Since(start))
			} else {
				m.recordProxyResult(ruleKey, proxy, r, http.StatusBadGateway, 0, 0, target.raw, errMsg, 0)
			}
			return
		}
		if statsNeeded {
			m.recordProxyResult(ruleKey, proxy, r, status, rpRequestBytesIn(r), bytesOut, target.raw, "", time.Since(start))
		}
		return
	}

	targetStr, err := m.pickTarget(ruleKey, proxy, clientIP)
	if err != nil {
		m.writeErrorResponse(w, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, r.URL.Path, clientIP, false, false)
		m.recordProxyResult(ruleKey, proxy, r, http.StatusBadGateway, 0, 0, "", err.Error(), 0)
		return
	}
	target, err := rpParseTarget(targetStr)
	if err != nil {
		m.writeErrorResponse(w, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, r.URL.Path, clientIP, false, false)
		m.recordProxyResult(ruleKey, proxy, r, http.StatusBadGateway, 0, 0, targetStr, err.Error(), 0)
		return
	}
	m.serveProxyLegacy(w, r, rt, ruleKey, proxy, prefix, targetStr, target, clientIP)
}

func (m *reverseproxyManager) serveProxyLegacy(w http.ResponseWriter, r *http.Request, rt *rpRuntime, ruleKey string, proxy *rpProxyConfig, prefix string, targetStr string, target *url.URL, clientIP string) {
	start := time.Now()
	origHost := r.Host
	origPath := r.URL.Path
	origRawPath := r.URL.RawPath
	origQuery := r.URL.RawQuery
	forwardPath := rpStripPathPrefix(origPath, prefix)
	rec := &rpResponseWriter{ResponseWriter: w}
	var proxyErr error
	var transport *http.Transport
	if proxy.fast != nil && proxy.fast.transport != nil {
		transport = proxy.fast.transport
	} else {
		transport = m.getTransport(proxy)
	}
	isTLS := r.TLS != nil

	rp := &httputil.ReverseProxy{
		Transport: transport,
		Director: func(out *http.Request) {
			out.URL.Scheme = target.Scheme
			out.URL.Host = target.Host
			out.URL.Path = rpJoinURLPath(target.Path, forwardPath)
			out.URL.RawPath = ""
			out.URL.RawQuery = rpJoinQuery(target.RawQuery, origQuery)
			if proxy.UseTargetHost {
				out.Host = target.Host
			} else {
				out.Host = origHost
			}
			out.Header.Set("lucky-webauth-internal-bridge", rpRandomBridge())
			if proxy.AddRemoteIP {
				key := proxy.AddRemoteIPKey
				if key == "" {
					key = "X-Forwarded-For"
				}
				if existing := out.Header.Get(key); existing != "" {
					out.Header.Set(key, existing+", "+clientIP)
				} else {
					out.Header.Set(key, clientIP)
				}
			}
			if proxy.AddProto {
				key := proxy.AddProtoKey
				if key == "" {
					key = "X-Forwarded-Proto"
				}
				if isTLS {
					out.Header.Set(key, "https")
				} else {
					out.Header.Set(key, "http")
				}
			}
			for _, hm := range proxy.BackendRequestHeaders {
				name := stringField(hm, "Name")
				if name == "" {
					continue
				}
				action := strings.ToLower(stringField(hm, "Action"))
				if strings.EqualFold(name, "Host") {
					if action == "delete" || action == "remove" {
						out.Host = ""
					} else {
						out.Host = stringField(hm, "Value")
					}
					continue
				}
				if action == "delete" || action == "remove" {
					out.Header.Del(name)
				} else {
					out.Header.Set(name, stringField(hm, "Value"))
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if proxy.EnableCrossDomain {
				origin := r.Header.Get("Origin")
				allow := proxy.CustomCrossDomain
				if allow == "" {
					if origin != "" {
						allow = origin
					} else {
						allow = "*"
					}
				}
				resp.Header.Set("Access-Control-Allow-Origin", allow)
				methods := proxy.CustomCrossMethods
				if methods == "" {
					methods = "GET, POST, PUT, DELETE, OPTIONS"
				}
				resp.Header.Set("Access-Control-Allow-Methods", methods)
				resp.Header.Set("Access-Control-Allow-Headers", "*")
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			proxyErr = err
			m.writeErrorResponse(rw, rt, proxy.ErrorResponseGroup, http.StatusBadGateway, origPath, clientIP, false, false)
		},
	}
	rp.ServeHTTP(rec, r)
	status := rec.status
	if status == 0 {
		status = http.StatusOK
	}
	bytesIn := r.ContentLength
	if bytesIn < 0 {
		bytesIn = 0
	}
	bytesIn += int64(len(r.Method) + len(r.URL.RequestURI()) + 64)
	errMsg := ""
	if proxyErr != nil {
		errMsg = proxyErr.Error()
	}
	m.recordProxyResult(ruleKey, proxy, r, status, bytesIn, rec.bytes, targetStr, errMsg, time.Since(start))
	_ = origRawPath
}

func rpRandomBridge() string {
	return rpNextBridge()
}

func rpClientIP(r *http.Request) string {
	addr := strings.TrimSpace(r.RemoteAddr)
	if len(addr) > 0 {
		if addr[0] == '[' {
			if i := strings.IndexByte(addr, ']'); i > 1 {
				return addr[1:i]
			}
		} else if i := strings.LastIndexByte(addr, ':'); i > 0 {
			return addr[:i]
		}
	}
	return addr
}

func rpHostOnly(hostport string) string {
	host := strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func rpSelectProxy(rule *rpRuleConfig, r *http.Request) (*rpProxyConfig, string) {
	host := rpHostOnly(r.Host)
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	for _, sub := range rule.SubRules {
		if !sub.Enable {
			continue
		}
		if prefix, ok := rpMatchDomains(sub.Domains, host, path); ok {
			return sub, prefix
		}
	}
	if rule.DefaultProxy != nil {
		return rule.DefaultProxy, ""
	}
	return nil, ""
}

func rpMatchDomains(domains []string, host, path string) (string, bool) {
	if len(domains) == 0 {
		return "", true
	}
	bestPrefix := ""
	matched := false
	for _, dom := range domains {
		dom = strings.TrimSpace(dom)
		if dom == "" {
			return "", true
		}
		hostPat := dom
		prefix := ""
		if idx := strings.Index(dom, "/"); idx >= 0 {
			hostPat = dom[:idx]
			prefix = dom[idx:]
		}
		hostPat = strings.ToLower(strings.TrimSuffix(hostPat, "."))
		if hostPat != "" {
			if strings.HasPrefix(hostPat, "*.") {
				suffix := hostPat[1:] // ".example.com"
				if !strings.HasSuffix(host, suffix) {
					continue
				}
			} else if hostPat == "*" {
				// match any host
			} else if hostPat != host {
				continue
			}
		}
		if prefix != "" && prefix != "/" {
			if path != prefix && !strings.HasPrefix(path, prefix+"/") {
				continue
			}
		}
		if !matched || len(prefix) > len(bestPrefix) {
			bestPrefix = prefix
			matched = true
		}
	}
	if !matched {
		return "", false
	}
	if bestPrefix == "/" {
		bestPrefix = ""
	}
	return bestPrefix, true
}

func rpStripPathPrefix(path, prefix string) string {
	if prefix == "" || prefix == "/" {
		if path == "" {
			return "/"
		}
		return path
	}
	if path == prefix {
		return "/"
	}
	if strings.HasPrefix(path, prefix+"/") {
		out := strings.TrimPrefix(path, prefix)
		if out == "" {
			return "/"
		}
		return out
	}
	if path == "" {
		return "/"
	}
	return path
}

func rpJoinURLPath(base, req string) string {
	if req == "" {
		req = "/"
	}
	if base == "" || base == "/" {
		if !strings.HasPrefix(req, "/") {
			return "/" + req
		}
		return req
	}
	base = strings.TrimSuffix(base, "/")
	if req == "/" {
		return base + "/"
	}
	return base + "/" + strings.TrimPrefix(req, "/")
}

func rpJoinQuery(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "&" + b
}

func rpParseTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty target")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid target %q", raw)
	}
	return u, nil
}

func (m *reverseproxyManager) pickTarget(ruleKey string, proxy *rpProxyConfig, clientIP string) (string, error) {
	counterKey := ruleKey + "\x00" + proxy.Key
	if proxy.BackendPool != nil {
		if nodesArr, ok := proxy.BackendPool["Nodes"].([]any); ok && len(nodesArr) > 0 {
			type node struct {
				address string
				weight  int
			}
			nodes := make([]node, 0, len(nodesArr))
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
				nodes = append(nodes, node{address: addr, weight: w})
			}
			if len(nodes) == 0 {
				return "", fmt.Errorf("no available backend nodes")
			}
			policy := strings.ToLower(stringField(proxy.BackendPool, "Policy"))
			m.rrMu.Lock()
			c := m.rrCounters[counterKey]
			m.rrCounters[counterKey] = c + 1
			m.rrMu.Unlock()
			if strings.Contains(policy, "ip_hash") || strings.Contains(policy, "ip_hash") {
				h := fnv.New32a()
				_, _ = h.Write([]byte(clientIP))
				idx := int(h.Sum32() % uint32(len(nodes)))
				return nodes[idx].address, nil
			}
			total := 0
			for _, n := range nodes {
				total += n.weight
			}
			pos := int(c % uint64(total))
			acc := 0
			for _, n := range nodes {
				acc += n.weight
				if pos < acc {
					return n.address, nil
				}
			}
			return nodes[0].address, nil
		}
	}
	if len(proxy.Locations) == 0 {
		return "", fmt.Errorf("no upstream locations configured")
	}
	m.rrMu.Lock()
	c := m.rrCounters[counterKey]
	m.rrCounters[counterKey] = c + 1
	m.rrMu.Unlock()
	return proxy.Locations[int(c%uint64(len(proxy.Locations)))], nil
}

func (m *reverseproxyManager) getTransport(proxy *rpProxyConfig) *http.Transport {
	key := fmt.Sprintf("insecure=%v;disablekeep=%v;timeout=%.0f", proxy.InsecureSkipVerify, proxy.DisableLongConn, proxy.HttpClientTimeout)
	m.transportMu.Lock()
	defer m.transportMu.Unlock()
	if t, ok := m.transports[key]; ok {
		return t
	}
	dialTimeout := 5 * time.Second
	if proxy.HttpTimeout > 0 && proxy.HttpTimeout < dialTimeout {
		dialTimeout = proxy.HttpTimeout
	}
	t := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          2048,
		MaxIdleConnsPerHost:   512,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       120 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
		DisableKeepAlives:     proxy.DisableLongConn,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: proxy.InsecureSkipVerify, //nolint:gosec
			MinVersion:         tls.VersionTLS10,
		},
	}
	if proxy.HttpTimeout > 0 {
		t.ResponseHeaderTimeout = proxy.HttpTimeout
	}
	m.transports[key] = t
	return t
}

// ---------- auth helpers ----------

func rpBasicAuthOK(proxy *rpProxyConfig, r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	for _, line := range proxy.BasicAuthUserList {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 2 {
			continue
		}
		if parts[0] == user && parts[1] == pass {
			return true
		}
	}
	return false
}

func rpIsBrowserUA(ua string) bool {
	ua = strings.ToLower(ua)
	return strings.Contains(ua, "mozilla/") || strings.Contains(ua, "chrome/") || strings.Contains(ua, "safari/") || strings.Contains(ua, "firefox/") || strings.Contains(ua, "edge/")
}

func rpWebAuthOK(proxy *rpProxyConfig, r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, proxy.WebAuthPathPrefix) && rpIsBrowserUA(r.UserAgent()) {
		return true
	}
	for _, c := range r.Cookies() {
		if strings.Contains(strings.ToLower(c.Name), "webauth") && c.Value != "" {
			return true
		}
	}
	return false
}

// ---------- user-agent filter ----------

func rpToAnySlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

type rpUAResult struct {
	Source      string `json:"source"`
	Allowed     bool   `json:"allowed"`
	Matched     bool   `json:"matched"`
	MatchType   string `json:"matchType,omitempty"`
	RuleIndex   int    `json:"ruleIndex,omitempty"`
	MatchedText string `json:"matchedText,omitempty"`
}

func rpUAEval(mode string, keywords, regexes []string, ua string) (rpUAResult, string, string, int, string) {
	if mode != "blacklist" && mode != "whitelist" {
		return rpUAResult{}, "UserAgentFilterInvalidMode", "请选择有效的 UserAgent 过滤模式。", 0, ""
	}
	for i, kw := range keywords {
		if kw == "" {
			continue
		}
		if strings.Contains(ua, kw) {
			res := rpUAResult{Source: "local", Matched: true, MatchType: "keyword", RuleIndex: i + 1, MatchedText: kw}
			if mode == "blacklist" {
				res.Allowed = false
			} else {
				res.Allowed = true
			}
			return res, "", "", 0, ""
		}
	}
	for i, pat := range regexes {
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			msg := fmt.Sprintf("正则第 %d 行无效：%s", i+1, err.Error())
			return rpUAResult{}, "UserAgentRegexInvalid", msg, i + 1, err.Error()
		}
		if m := re.FindString(ua); m != "" {
			res := rpUAResult{Source: "local", Matched: true, MatchType: "regex", RuleIndex: i + 1, MatchedText: m}
			if mode == "blacklist" {
				res.Allowed = false
			} else {
				res.Allowed = true
			}
			return res, "", "", 0, ""
		}
	}
	if mode == "whitelist" {
		return rpUAResult{Source: "local", Allowed: false, Matched: false}, "", "", 0, ""
	}
	return rpUAResult{Source: "local", Allowed: true, Matched: false}, "", "", 0, ""
}

func rpUABlocked(filter map[string]any, ua string) (bool, bool) {
	if filter == nil {
		return false, false
	}
	mode := stringField(filter, "SafeUserAgentMode")
	if mode == "" {
		mode = "blacklist"
	}
	keywords := rpStringListString(filter["UserAgentfilter"])
	if len(keywords) == 0 {
		keywords = rpStringListString(filter["UserAgentFilter"])
	}
	regexes := rpStringListString(filter["UserAgentRegex"])
	if len(keywords) == 0 && len(regexes) == 0 {
		return false, false
	}
	res, errCode, _, _, _ := rpUAEval(mode, keywords, regexes, ua)
	if errCode != "" {
		return false, false
	}
	return !res.Allowed, true
}

// ---------- error responses ----------

func rpFindErrorGroup(cfg map[string]any, groupID string) map[string]any {
	if cfg == nil {
		return nil
	}
	if groupID == "" {
		groupID = stringField(cfg, "DefaultGroupID")
	}
	if groupID == "" || groupID == "builtin" {
		return nil
	}
	if arr, ok := cfg["Groups"].([]any); ok {
		for _, e := range arr {
			if gm, ok := e.(map[string]any); ok && stringField(gm, "ID") == groupID {
				return gm
			}
		}
	}
	return nil
}

func rpResolveErrorResponseFull(cfg map[string]any, defaults rpDefaults, groupID string, status int, reqPath, clientIP string, waf, wafUnavailable bool) (string, string, string) {
	builtin := defaults.ErrorResponsesBuiltin
	contentType := "text/html; charset=utf-8"
	body := "{{status_code}} {{status_text}}"
	source := "fallback"
	applyContent := func(v any) bool {
		if cm, ok := v.(map[string]any); ok && cm != nil {
			if ct := stringField(cm, "ContentType"); ct != "" {
				contentType = ct
			}
			if b, ok := cm["Body"].(string); ok {
				body = b
			}
			return true
		}
		return false
	}
	matchOverride := func(list any) (map[string]any, bool) {
		if arr, ok := list.([]any); ok {
			for _, e := range arr {
				if om, ok := e.(map[string]any); ok {
					for _, sc := range rpAnyInts(om["StatusCodes"]) {
						if sc == status {
							return om, true
						}
					}
				}
			}
		}
		return nil, false
	}
	group := rpFindErrorGroup(cfg, groupID)
	if wafUnavailable {
		source = "waf_unavailable"
		if group != nil && applyContent(group["WAFUnavailable"]) {
			// applied group override
		} else if builtin != nil {
			applyContent(builtin["WAFUnavailable"])
		}
	} else if waf {
		source = "waf"
		if group != nil && applyContent(group["WAF"]) {
			// applied group override
		} else if builtin != nil {
			applyContent(builtin["WAF"])
		}
	} else {
		if group != nil {
			if om, ok := matchOverride(group["Overrides"]); ok {
				applyContent(om["Content"])
				source = "status"
			} else if applyContent(group["Fallback"]) {
				source = "fallback"
			} else if builtin != nil {
				if om, ok := matchOverride(builtin["Overrides"]); ok {
					applyContent(om["Content"])
					source = "status"
				} else {
					applyContent(builtin["Fallback"])
				}
			}
		} else if builtin != nil {
			if om, ok := matchOverride(builtin["Overrides"]); ok {
				applyContent(om["Content"])
				source = "status"
			} else {
				applyContent(builtin["Fallback"])
			}
		}
	}
	statusText := http.StatusText(status)
	body = strings.NewReplacer(
		"{{status_code}}", strconv.Itoa(status),
		"{{status_text}}", statusText,
		"{{request_path}}", reqPath,
		"{{client_ip}}", clientIP,
		"{{client_ip_info}}", "",
	).Replace(body)
	return contentType, body, source
}

func rpResolveErrorResponse(cfg map[string]any, defaults rpDefaults, groupID string, status int, reqPath, clientIP string, waf, wafUnavailable bool) (string, string) {
	ct, body, _ := rpResolveErrorResponseFull(cfg, defaults, groupID, status, reqPath, clientIP, waf, wafUnavailable)
	return ct, body
}

func rpAnyInts(v any) []int {
	var out []int
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			out = append(out, rpToInt(e, 0))
		}
	case []int:
		out = append(out, t...)
	}
	return out
}

func (m *reverseproxyManager) writeErrorResponse(w http.ResponseWriter, rt *rpRuntime, groupID string, status int, reqPath, clientIP string, waf, wafUnavailable bool) {
	cfg := map[string]any(nil)
	if rt != nil {
		cfg = rt.errConfig
	}
	ct, body := rpResolveErrorResponse(cfg, m.defaults, groupID, status, reqPath, clientIP, waf, wafUnavailable)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// ---------- response writer ----------

type rpResponseWriter struct {
	http.ResponseWriter
	status   int
	bytes    int64
	hijacked bool
}

func (w *rpResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *rpResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *rpResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *rpResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	if w.status == 0 {
		w.status = http.StatusSwitchingProtocols
	}
	w.hijacked = true
	return h.Hijack()
}

func (w *rpResponseWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (w *rpResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// ---------- stats and access logs ----------

func rpNewStatEntry() map[string]any {
	return map[string]any{
		"Connections":           0,
		"TrafficIn":             int64(0),
		"TrafficOut":            int64(0),
		"InSpeed":               0,
		"OutSpeed":              0,
		"CorazaProtectionTimes": 0,
	}
}

func rpEnsureRuleStatsLocked(m *reverseproxyManager, rule map[string]any) map[string]any {
	rk := stringField(rule, "RuleKey")
	sm := m.stats[rk]
	if sm == nil {
		sm = map[string]any{}
		m.stats[rk] = sm
	}
	if _, ok := sm["Connections"]; !ok {
		sm["Connections"] = 0
	}
	if _, ok := sm["TrafficIn"]; !ok {
		sm["TrafficIn"] = int64(0)
	}
	if _, ok := sm["TrafficOut"]; !ok {
		sm["TrafficOut"] = int64(0)
	}
	if _, ok := sm["InSpeed"]; !ok {
		sm["InSpeed"] = 0
	}
	if _, ok := sm["OutSpeed"]; !ok {
		sm["OutSpeed"] = 0
	}
	if _, ok := sm["CorazaProtectionTimes"]; !ok {
		sm["CorazaProtectionTimes"] = 0
	}
	if _, ok := sm["DefaultProxy"].(map[string]any); !ok {
		sm["DefaultProxy"] = rpNewStatEntry()
	}
	pl, _ := sm["ProxyList"].(map[string]any)
	if pl == nil {
		pl = map[string]any{}
		sm["ProxyList"] = pl
	}
	if list, ok := rule["ProxyList"].([]any); ok {
		for _, e := range list {
			if sub, ok := e.(map[string]any); ok {
				sk := stringField(sub, "Key")
				if _, ok := pl[sk]; !ok {
					pl[sk] = rpNewStatEntry()
				}
			}
		}
	}
	return sm
}

func rpStatAdd(entry map[string]any, key string, delta int64) {
	cur := rpToInt64(entry[key])
	entry[key] = cur + delta
}

func (m *reverseproxyManager) recordProxyStatsLocked(ruleKey string, proxy *rpProxyConfig, status int, bytesIn, bytesOut int64) {
	if proxy == nil {
		return
	}
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		return
	}
	rule := m.rules[idx]
	if boolField(rule, "DisableStatistics") {
		return
	}
	sm := rpEnsureRuleStatsLocked(m, rule)
	rpStatAdd(sm, "TrafficIn", bytesIn)
	rpStatAdd(sm, "TrafficOut", bytesOut)
	var entry map[string]any
	if proxy.Key == ruleKey {
		entry, _ = sm["DefaultProxy"].(map[string]any)
	} else if pl, ok := sm["ProxyList"].(map[string]any); ok {
		entry, _ = pl[proxy.Key].(map[string]any)
		if entry == nil {
			entry = rpNewStatEntry()
			pl[proxy.Key] = entry
		}
	}
	if entry != nil {
		rpStatAdd(entry, "TrafficIn", bytesIn)
		rpStatAdd(entry, "TrafficOut", bytesOut)
	}
	rpStatAdd(m.globalStats, "requests", 1)
	rpStatAdd(m.globalStats, "bytesIn", bytesIn)
	rpStatAdd(m.globalStats, "bytesOut", bytesOut)
	switch {
	case status >= 500:
		rpStatAdd(m.globalStats, "status5xx", 1)
	case status >= 400:
		rpStatAdd(m.globalStats, "status4xx", 1)
	case status >= 300:
		rpStatAdd(m.globalStats, "status3xx", 1)
	case status >= 200:
		rpStatAdd(m.globalStats, "status2xx", 1)
	}
	if status >= 400 {
		rpStatAdd(m.globalStats, "errors", 1)
	}
}

func (m *reverseproxyManager) recordProxyResult(ruleKey string, proxy *rpProxyConfig, r *http.Request, status int, bytesIn, bytesOut int64, target, errMsg string, duration time.Duration) {
	if proxy == nil {
		return
	}
	now := time.Now().In(appLocation)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordProxyStatsLocked(ruleKey, proxy, status, bytesIn, bytesOut)
	if proxy.EnableAccessLog {
		key := rpLogKey(ruleKey, proxy.Key)
		entry := map[string]any{
			"LogTime":    now.Format("2006/01/02 15:04:05"),
			"Method":     r.Method,
			"URL":        r.URL.RequestURI(),
			"Path":       r.URL.Path,
			"Host":       r.Host,
			"IP":         rpClientIP(r),
			"StatusCode": status,
			"Status":     status,
			"BytesIn":    bytesIn,
			"BytesOut":   bytesOut,
			"DurationMS": duration.Milliseconds(),
			"UserAgent":  r.UserAgent(),
			"Referer":    r.Referer(),
			"Target":     target,
			"Error":      errMsg,
		}
		list := append(m.accessLogs[key], entry)
		if len(list) > 1000 {
			list = list[len(list)-1000:]
		}
		m.accessLogs[key] = list
	}
	if errMsg != "" {
		key := rpLogKey(ruleKey, proxy.Key)
		be := map[string]any{
			"Time": now.Format("2006/01/02 15:04:05"), "Target": target,
			"Path": r.URL.Path, "Error": errMsg, "StatusCode": status,
		}
		list := append(m.backendErrs[key], be)
		if len(list) > 20 {
			list = list[len(list)-20:]
		}
		m.backendErrs[key] = list
	}
}
