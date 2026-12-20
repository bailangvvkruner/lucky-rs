package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ddnsCallbackUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/166.0.0.0 Safari/537.36 Edg/166.0.0.0"
const ddnsIPQueryUA = "Lucky/DDNS (linux;amd64) https://lucky666.cn"

type ddnsIPCacheEntry struct {
	ip     string
	expiry time.Time
}

var ddnsIPCache = struct {
	mu sync.Mutex
	m  map[string]ddnsIPCacheEntry
}{m: map[string]ddnsIPCacheEntry{}}

func ddnsCacheGet(key string) (string, bool) {
	ddnsIPCache.mu.Lock()
	defer ddnsIPCache.mu.Unlock()
	e, ok := ddnsIPCache.m[key]
	if !ok || !time.Now().Before(e.expiry) {
		return "", false
	}
	return e.ip, true
}

func ddnsCacheSet(key, ip string) {
	ddnsIPCache.mu.Lock()
	ddnsIPCache.m[key] = ddnsIPCacheEntry{ip: ip, expiry: time.Now().Add(time.Second)}
	ddnsIPCache.mu.Unlock()
}

func ddnsFamilyLabel(family int) string {
	if family == 6 {
		return "IPv6"
	}
	return "IPv4"
}

func ddnsDialNetwork(family int) string {
	if family == 6 {
		return "tcp6"
	}
	return "tcp"
}

func ddnsFamilyDialContext(ctx context.Context, dialer *net.Dialer, network, addr string, family int) (net.Conn, error) {
	return dialer.DialContext(ctx, network, addr)
}

func ddnsHTTPClientForTask(family int, timeout time.Duration, insecure bool, proxyType, proxyAddr, proxyUser, proxyPassword string) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if family == 4 || family == 6 {
		network := ddnsDialNetwork(family)
		dialer.Control = nil
		tr := &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return ddnsFamilyDialContext(ctx, dialer, network, addr, family)
			},
			TLSHandshakeTimeout: timeout,
		}
		if proxyType != "" && proxyAddr != "" {
			pu := &url.URL{Scheme: proxyType, Host: proxyAddr}
			if proxyUser != "" || proxyPassword != "" {
				pu.User = url.UserPassword(proxyUser, proxyPassword)
			}
			tr.Proxy = http.ProxyURL(pu)
		}
		return ddnsBuildHTTPClient(tr, timeout, insecure)
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DisableKeepAlives:   true,
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: timeout,
	}
	if proxyType != "" && proxyAddr != "" {
		pu := &url.URL{Scheme: proxyType, Host: proxyAddr}
		if proxyUser != "" || proxyPassword != "" {
			pu.User = url.UserPassword(proxyUser, proxyPassword)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	return ddnsBuildHTTPClient(tr, timeout, insecure)
}

// helper type trick: inline TLS config via custom transport wrapper omitted field.
// (see ddnsTLSClient below; kept separate to avoid touching unrelated structs)

var ddnsIPv4Re = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)

func extractFirstIPFamily(body string, family int) string {
	body = strings.TrimSpace(body)
	if family == 4 {
		for _, m := range ddnsIPv4Re.FindAllString(body, -1) {
			if ip := net.ParseIP(m); ip != nil && ip.To4() != nil && !strings.HasPrefix(m, "0") {
				return ip.To4().String()
			}
		}
		return ""
	}
	// IPv6: look for tokens containing ':' made of hex/colon/dot characters.
	fields := strings.FieldsFunc(body, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == ':' || r == '.')
	})
	best := ""
	for _, tok := range fields {
		tok = strings.TrimSpace(tok)
		if tok == "" || !strings.Contains(tok, ":") {
			continue
		}
		tok = strings.TrimSuffix(tok, ".")
		if i := strings.Index(tok, "%"); i >= 0 {
			tok = tok[:i]
		}
		ip := net.ParseIP(tok)
		if ip == nil || ip.To4() != nil || ip.To16() == nil {
			continue
		}
		if best == "" || len(tok) > len(best) {
			best = ip.String()
		}
	}
	return best
}

func ddnsHTTPGetIP(ctx context.Context, client *http.Client, rawURL string, family int) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", ddnsIPQueryUA)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	body := string(bodyBytes)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Failed_to_obtain_IP_from_interface [%s][%s][%s]", rawURL, ddnsFamilyLabel(family), body)
	}
	ip := extractFirstIPFamily(body, family)
	if ip == "" {
		return "", fmt.Errorf("Failed_to_obtain_IP_from_interface [%s][%s][%s]", rawURL, ddnsFamilyLabel(family), body)
	}
	return ip, nil
}

func ddnsQuerySTUN(ctx context.Context, rawURL string, family int, timeout time.Duration) (string, error) {
	hp := strings.TrimPrefix(rawURL, "stun://")
	if i := strings.IndexAny(hp, "/?"); i >= 0 {
		hp = hp[:i]
	}
	if _, _, err := net.SplitHostPort(hp); err != nil {
		hp = net.JoinHostPort(hp, "3478")
	}
	if timeout <= 0 || timeout > 5*time.Second {
		timeout = 5 * time.Second
	}
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	// Use a family-specific UDP/TCP STUN request implementation matching Lucky.
	ip, err := ddnsSTUNExchange(hp, family, timeout)
	if err != nil {
		return "", fmt.Errorf("unexpected STUN response: %v", err)
	}
	if ip == "" {
		return "", fmt.Errorf("Failed_to_obtain_IP_from_interface [%s][%s][]", rawURL, ddnsFamilyLabel(family))
	}
	return ip, nil
}

func ddnsSTUNExchange(hp string, family int, timeout time.Duration) (string, error) {
	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], 0x0001)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	_, _ = randRead(req[8:20])
	network := "udp4"
	if family == 6 {
		network = "udp6"
	}
	conn, err := net.DialTimeout(network, hp, timeout)
	if err != nil {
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
		return "", err
	}
	if n < 20 || binary.BigEndian.Uint16(buf[0:2]) != 0x0101 {
		return "", fmt.Errorf("invalid stun response")
	}
	mlen := int(binary.BigEndian.Uint16(buf[2:4]))
	if 20+mlen > n {
		mlen = n - 20
	}
	addr, err := stunParseMapped(buf[0:20], buf[20:20+mlen])
	if err != nil {
		return "", err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return "", fmt.Errorf("invalid stun mapped address")
	}
	if family == 4 && ip.To4() == nil {
		return "", fmt.Errorf("stun returned non-IPv4 address")
	}
	if family == 6 && (ip.To4() != nil || ip.To16() == nil) {
		return "", fmt.Errorf("stun returned non-IPv6 address")
	}
	return ip.String(), nil
}

func randRead(b []byte) (int, error) {
	// small indirection so crypto/rand isn't imported twice under another name
	return ddnsCryptoRandRead(b)
}

func ddnsQueryDNS(ctx context.Context, rawURL string, family int, timeout time.Duration) (string, error) {
	rest := strings.TrimPrefix(rawURL, "dns://")
	hostPort := rest
	pathPart := ""
	if i := strings.Index(rest, "/"); i >= 0 {
		hostPort = rest[:i]
		pathPart = strings.TrimPrefix(rest[i:], "/")
	}
	if hostPort == "" {
		return "", fmt.Errorf("invalid dns source")
	}
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		hostPort = net.JoinHostPort(hostPort, "53")
	}
	parts := strings.Split(pathPart, "/")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return "", fmt.Errorf("invalid dns source")
	}
	domain := strings.TrimSpace(parts[0])
	qtype := uint16(1)
	if family == 6 {
		qtype = 28
	}
	if len(parts) > 1 {
		switch strings.ToUpper(strings.TrimSpace(parts[1])) {
		case "AAAA":
			qtype = 28
		case "A":
			qtype = 1
		}
	}
	if timeout <= 0 || timeout > 5*time.Second {
		timeout = 5 * time.Second
	}
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	query := ddnsBuildDNSQuery(domain, qtype)
	network := "udp4"
	if family == 6 {
		network = "udp6"
	}
	conn, err := net.DialTimeout(network, hostPort, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	if n < 12 {
		return "", fmt.Errorf("dns response too short")
	}
	nscount := int(binary.BigEndian.Uint16(buf[6:8]))
	ancount := int(binary.BigEndian.Uint16(buf[8:10]))
	_ = nscount
	off := 12
	for {
		next, err := ddnsSkipDNSName(buf[:n], off)
		if err != nil {
			return "", err
		}
		off = next
		if off+4 > n {
			return "", fmt.Errorf("dns response truncated")
		}
		off += 4
		break
	}
	for i := 0; i < ancount; i++ {
		next, err := ddnsSkipDNSName(buf[:n], off)
		if err != nil {
			return "", err
		}
		off = next
		if off+10 > n {
			return "", fmt.Errorf("dns response truncated")
		}
		typ := binary.BigEndian.Uint16(buf[off : off+2])
		class := binary.BigEndian.Uint16(buf[off+2 : off+4])
		rdlen := int(binary.BigEndian.Uint16(buf[off+8 : off+10]))
		off += 10
		if off+rdlen > n {
			return "", fmt.Errorf("dns response truncated")
		}
		data := buf[off : off+rdlen]
		off += rdlen
		_ = class
		if typ == 1 && rdlen == 4 && family == 4 {
			return net.IP(data).String(), nil
		}
		if typ == 28 && rdlen == 16 && family == 6 {
			return net.IP(data).String(), nil
		}
	}
	return "", fmt.Errorf("DNS query returned no records of the requested type")
}

func ddnsBuildDNSQuery(domain string, qtype uint16) []byte {
	var b bytes.Buffer
	id := make([]byte, 2)
	_, _ = ddnsCryptoRandRead(id)
	b.Write(id)
	b.Write([]byte{0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(label) > 63 {
			label = label[:63]
		}
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0)
	var q [4]byte
	binary.BigEndian.PutUint16(q[0:2], qtype)
	binary.BigEndian.PutUint16(q[2:4], 1)
	b.Write(q[:])
	return b.Bytes()
}

func ddnsSkipDNSName(buf []byte, off int) (int, error) {
	for {
		if off >= len(buf) {
			return 0, fmt.Errorf("dns name out of bounds")
		}
		l := int(buf[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xc0 == 0xc0 {
			if off+2 > len(buf) {
				return 0, fmt.Errorf("dns compression out of bounds")
			}
			return off + 2, nil
		}
		off += 1 + l
	}
}

func ddnsLoadODHCPDClients() (string, []map[string]string, error) {
	leasePaths := []string{"/tmp/odhcpd.leases"}
	hostPaths := []string{"/tmp/hosts/odhcpd"}
	leaseFile := ""
	for _, p := range leasePaths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			leaseFile = p
			break
		}
	}
	hostFile := ""
	for _, p := range hostPaths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			hostFile = p
			break
		}
	}
	if leaseFile == "" && hostFile == "" {
		return "", nil, fmt.Errorf("DHCPv6 lease file not found (checked /tmp/odhcpd.leases, /tmp/hosts/odhcpd)")
	}
	usedPath := leaseFile
	if usedPath == "" {
		usedPath = hostFile
	}
	leaseContent := ""
	if leaseFile != "" {
		b, err := os.ReadFile(leaseFile)
		if err != nil {
			return "", nil, err
		}
		leaseContent = string(b)
	}
	hostContent := ""
	if hostFile != "" {
		b, err := os.ReadFile(hostFile)
		if err != nil {
			return "", nil, err
		}
		hostContent = string(b)
	}
	clients := parseODHCPDLeaseFile(leaseContent, leaseFile)
	if len(clients) == 0 && leaseFile == "" && hostFile != "" {
		clients = parseODHCPDHostsOnly(hostContent)
	} else if hostContent != "" {
		clients = ddnsMergeODHCPDHosts(clients, hostContent)
	}
	return usedPath, clients, nil
}

type ddnsLeaseRecord struct {
	iface string
	duid  string
	iaid  uint64
	addr  string
	name  string
}

func parseODHCPDLeaseFile(content, path string) []map[string]string {
	lines := strings.Split(content, "\n")
	var leases []ddnsLeaseRecord
	seen := map[string]bool{}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 9 || fields[0] != "#" || fields[7] != "128" {
			continue
		}
		duidHex := fields[2]
		if _, err := hex.DecodeString(duidHex); err != nil || len(duidHex) == 0 {
			continue
		}
		iaid, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil {
			continue
		}
		if _, err := strconv.ParseInt(fields[5], 10, 64); err != nil {
			continue
		}
		if _, err := strconv.ParseUint(fields[6], 16, 64); err != nil {
			continue
		}
		name := strings.TrimSpace(fields[4])
		if name == "-" {
			name = ""
		}
		for _, tok := range fields[8:] {
			tok = strings.TrimSuffix(tok, "/128")
			p, err := netip.ParsePrefix(tok)
			if err != nil {
				if a, err2 := netip.ParseAddr(tok); err2 == nil {
					p = netip.PrefixFrom(a, a.BitLen())
				} else {
					continue
				}
			}
			if !p.Addr().Is6() || p.Addr().Is4In6() {
				continue
			}
			addr := p.Addr().String()
			key := fields[1] + "|" + strings.ToLower(duidHex) + "|" + strconv.FormatUint(iaid, 10) + "|" + addr
			if seen[key] {
				continue
			}
			seen[key] = true
			leases = append(leases, ddnsLeaseRecord{iface: fields[1], duid: duidHex, iaid: iaid, addr: addr, name: name})
		}
	}
	out := make([]map[string]string, 0, len(leases))
	for _, l := range leases {
		out = append(out, map[string]string{"Name": l.name, "DUID": l.duid, "IPv6Addr": l.addr})
	}
	return out
}

func ddnsParseHostsAddresses(content string) map[string]string {
	names := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		a, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		name := fields[1]
		if name == "-" {
			name = ""
		}
		names[a.String()] = name
	}
	return names
}

func ddnsMergeODHCPDHosts(clients []map[string]string, hostContent string) []map[string]string {
	names := ddnsParseHostsAddresses(hostContent)
	for _, c := range clients {
		if name, ok := names[c["IPv6Addr"]]; ok {
			if name != "" {
				c["Name"] = name
			}
		}
	}
	return clients
}

func parseODHCPDHostsOnly(content string) []map[string]string {
	names := ddnsParseHostsAddresses(content)
	out := make([]map[string]string, 0, len(names))
	for addr, name := range names {
		out = append(out, map[string]string{"Name": name, "DUID": "", "IPv6Addr": addr})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return netip.MustParseAddr(out[i]["IPv6Addr"]).Less(netip.MustParseAddr(out[j]["IPv6Addr"]))
	})
	return out
}
func ddnsRunShellCommand(ctx context.Context, command string) (string, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func ddnsFirstCommandIP(output string, family int) string {
	fields := strings.Fields(output)
	for _, f := range fields {
		if ip := net.ParseIP(strings.Trim(f, ",;()[]{}\"'")); ip != nil {
			if family == 4 && ip.To4() != nil {
				return ip.To4().String()
			}
			if family == 6 && ip.To4() == nil && ip.To16() != nil {
				return ip.String()
			}
		}
	}
	return extractFirstIPFamily(output, family)
}

func ddnsResolveNetInterfaceV4(ifaceName, pattern string) (string, error) {
	var rx *regexp.Regexp
	if strings.TrimSpace(pattern) != "" {
		var err error
		rx, err = regexp.Compile(strings.TrimSpace(pattern))
		if err != nil {
			return "", fmt.Errorf("invalid IPReg")
		}
	}
	check := func(ip net.IP) bool {
		if ip == nil || ip.To4() == nil {
			return false
		}
		s := ip.To4().String()
		if rx != nil {
			return rx.MatchString(s)
		}
		return true
	}
	if strings.TrimSpace(ifaceName) != "" {
		ifc, err := net.InterfaceByName(strings.TrimSpace(ifaceName))
		if err != nil {
			return "", fmt.Errorf("route ip+net: no such network interface")
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return "", err
		}
		var candidates []string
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
			if ip.IsLoopback() && !strings.EqualFold(ifaceName, "lo") {
				continue
			}
			if check(ip) {
				candidates = append(candidates, ip.To4().String())
			}
		}
		if len(candidates) == 0 {
			return "", fmt.Errorf("no IPv4 address found on interface %s", ifaceName)
		}
		return candidates[0], nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.To4() != nil && !ip.IsLoopback() && check(ip) {
				return ip.To4().String(), nil
			}
		}
	}
	return "", fmt.Errorf("no IPv4 address found on any interface")
}

func ddnsResolveNetInterfaceV6(ifaceName, filter string, smart bool, preference string, verify bool, targets string) (string, error) {
	if preference == "" {
		preference = "stable"
	}
	opts := ddnsIPv6Options{
		Interface:  strings.TrimSpace(ifaceName),
		Filter:     strings.TrimSpace(filter),
		Smart:      smart,
		Preference: preference,
		Verify:     verify,
		Targets:    strings.TrimSpace(targets),
	}
	res := selectLocalIPv6Address(opts, "")
	if res.Err != nil {
		return "", res.Err
	}
	if res.IP == "" {
		if res.Message != "" {
			return "", fmt.Errorf("%s", res.Message)
		}
		return "", fmt.Errorf("no public IPv6 address")
	}
	return res.IP, nil
}

func (m *ddnsManager) queryIPSource(ctx context.Context, t *ddnsTask, family int, kind, value string) (string, error) {
	prefix := ddnsFamilyLabel(family)
	key := fmt.Sprintf("%d|%s|%s", family, kind, value)
	if ip, ok := ddnsCacheGet(key); ok {
		return ip, nil
	}
	timeout := time.Duration(t.HttpClientTimeout) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	var ip string
	var err error
	switch kind {
	case "url":
		if strings.HasPrefix(value, "stun://") {
			ip, err = ddnsQuerySTUN(ctx, value, family, timeout)
		} else if strings.HasPrefix(value, "dns://") {
			ip, err = ddnsQueryDNS(ctx, value, family, timeout)
		} else {
			client := ddnsHTTPClientForTask(family, timeout, t.InsecureSkipVerify, t.DNS.HttpClientProxyType, t.DNS.HttpClientProxyAddr, t.DNS.HttpClientProxyUser, t.DNS.HttpClientProxyPassword)
			ip, err = ddnsHTTPGetIP(ctx, client, value, family)
		}
	case "command":
		var out string
		out, err = ddnsRunShellCommand(ctx, value)
		if err == nil {
			ip = ddnsFirstCommandIP(out, family)
			if ip == "" {
				err = fmt.Errorf("Failed_to_obtain_IP_from_interface [command][%s][%s]", prefix, out)
			}
		}
	case "netInterface":
		if family == 4 {
			ip, err = ddnsResolveNetInterfaceV4(value, strings.TrimSpace(t.V4NetInterfaceIPReg))
		} else {
			ip, err = ddnsResolveNetInterfaceV6(value, t.V6NetInterfaceIPReg, t.V6NetInterfaceSmart, t.V6NetInterfacePreference, t.V6NetInterfaceVerify, t.V6NetInterfaceProbeTargets)
		}
	case "odhcpdfile":
		file, clients, e := ddnsLoadODHCPDClients()
		if e != nil {
			err = e
		} else {
			_ = file
			duid := strings.TrimSpace(t.V6DUID)
			if duid == "" {
				duid = strings.TrimSpace(t.PreDUID)
			}
			found := ""
			for _, c := range clients {
				if strings.EqualFold(strings.TrimSpace(c["DUID"]), duid) {
					found = c["IPv6Addr"]
					break
				}
			}
			if found == "" {
				err = fmt.Errorf("ODHCPD client not found")
			} else {
				ip = found
			}
		}
	case "router":
		src := t.V4RouterIP
		if family == 6 {
			src = t.V6RouterIP
		}
		if src == nil {
			err = fmt.Errorf("RouterInvalidConfig")
		} else {
			ip, err = ddnsQueryRouterIP(ctx, src, family)
		}
	default:
		err = fmt.Errorf("Unsupported_method_of_obtaining_IP [%s][%s]", kind, prefix)
	}
	if err != nil {
		return "", err
	}
	if ip != "" {
		ddnsCacheSet(key, ip)
	}
	return ip, nil
}

func (m *ddnsManager) getTaskIP(ctx context.Context, t *ddnsTask, family int) (string, string) {
	label := t.TaskName
	var typ, field string
	if family == 4 {
		typ = strings.TrimSpace(t.V4QueryIPType)
		if typ == "" {
			typ = "url"
		}
		field = t.V4QueryUrl
	} else {
		typ = strings.TrimSpace(t.V6QueryIPType)
		if typ == "" {
			typ = "url"
		}
		field = t.V6QueryUrl
	}
	famLabel := ddnsFamilyLabel(family)
	wrapErr := func(source, errText string) string {
		return fmt.Sprintf("[%s][Interface_access_failed [%s][%s]\n]\nAll_interfaces_querying_the_public_network_failed [%s][%s]",
			label, source, errText, famLabel, label)
	}
	switch typ {
	case "url":
		var sources []string
		for _, line := range strings.Split(field, "\n") {
			if s := strings.TrimSpace(line); s != "" {
				sources = append(sources, s)
			}
		}
		if len(sources) == 0 {
			errStr := fmt.Sprintf("All_interfaces_querying_the_public_network_failed [%s][%s]", famLabel, label)
			return "", errStr
		}
		var errs strings.Builder
		for _, src := range sources {
			ip, err := m.queryIPSource(ctx, t, family, "url", src)
			if err == nil && ip != "" {
				return ip, ""
			}
			if err == nil {
				err = fmt.Errorf("Failed_to_obtain_IP_from_interface [%s][%s][]", src, famLabel)
			}
			errs.WriteString(fmt.Sprintf("[%s][Interface_access_failed [%s][%s]\n]\n", label, src, err.Error()))
		}
		errs.WriteString(fmt.Sprintf("All_interfaces_querying_the_public_network_failed [%s][%s]", famLabel, label))
		return "", errs.String()
	case "netInterface":
		if family == 4 {
			ip, err := m.queryIPSource(ctx, t, 4, "netInterface", t.V4NetInterface)
			if err != nil {
				return "", wrapErr(t.V4NetInterface, err.Error())
			}
			return ip, ""
		}
		ip, err := m.queryIPSource(ctx, t, 6, "netInterface", t.V6NetInterface)
		if err != nil {
			return "", wrapErr(t.V6NetInterface, err.Error())
		}
		return ip, ""
	case "command":
		cmd := t.V4GetIPScript
		if family == 6 {
			cmd = t.V6GetIPScript
		}
		ip, err := m.queryIPSource(ctx, t, family, "command", cmd)
		if err != nil {
			return "", wrapErr(cmd, err.Error())
		}
		return ip, ""
	case "odhcpdfile":
		duid := t.V6DUID
		if duid == "" {
			duid = t.PreDUID
		}
		ip, err := m.queryIPSource(ctx, t, 6, "odhcpdfile", duid)
		if err != nil {
			m.addLog("获取 ODHCPD 设备信息失败："+err.Error(), "warn")
			return "", wrapErr(duid, err.Error())
		}
		return ip, ""
	case "router":
		src := t.V4RouterIP
		if family == 6 {
			src = t.V6RouterIP
		}
		ip, err := m.queryIPSource(ctx, t, family, "router", "")
		if err != nil {
			_ = src
			return "", wrapErr("router", err.Error())
		}
		return ip, ""
	default:
		return "", wrapErr(typ, fmt.Sprintf("Unsupported_method_of_obtaining_IP [%s][%s]", typ, famLabel))
	}
}

// sync -------------------------------------------------------------------------

type ddnsCallbackVars map[string]string

func ddnsFindPlaceholders(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		if s[i] == '{' {
			j := strings.IndexByte(s[i+1:], '}')
			if j >= 0 {
				name := s[i+1 : i+1+j]
				if name != "" {
					out = append(out, name)
				}
				i += j + 1
			}
		}
	}
	return out
}

func ddnsReplacePlaceholders(s string, vars map[string]string, hashPrefix bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '#' && i+1 < len(s) && s[i+1] == '{' {
			if hashPrefix {
				j := strings.IndexByte(s[i+2:], '}')
				if j >= 0 {
					name := s[i+2 : i+2+j]
					if val, ok := vars[name]; ok {
						b.WriteString(val)
					} else {
						b.WriteString(s[i : i+2+j+1])
					}
					i = i + 2 + j + 1
					continue
				}
			}
		}
		if s[i] == '{' {
			j := strings.IndexByte(s[i+1:], '}')
			if j >= 0 {
				name := s[i+1 : i+1+j]
				if val, ok := vars[name]; ok {
					b.WriteString(val)
				} else {
					b.WriteString(s[i : i+1+j+1])
				}
				i = i + 1 + j + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func ddnsReplaceCallbackString(s string, vars map[string]string) string {
	first := ddnsReplacePlaceholders(s, vars, true)
	return ddnsReplacePlaceholders(first, vars, false)
}

func ddnsRecordAnswer(rec *ddnsSyncRecord, vars map[string]string) (answer string, typ string, supported bool, missingVar string, emptyErr string) {
	typ = rec.recordType()
	var key string
	switch typ {
	case "A":
		key = "ipv4Address"
	case "AAAA":
		key = "ipv6Address"
	case "CNAME":
		key = "CNAMEContent"
	case "ALIESAIPS":
		key = "AliESAIPS"
	case "TXT", "SPF", "MX", "SRV", "CAA", "NS", "HTTPS", "SVCB":
		key = typ + "Content"
	default:
		return "", typ, false, "", ""
	}
	content := rec.dataString(key)
	for _, name := range ddnsFindPlaceholders(content) {
		if _, ok := vars[name]; !ok {
			return "", typ, true, name, ""
		}
	}
	answer = ddnsReplacePlaceholders(content, vars, false)
	answer = strings.TrimSpace(answer)
	if typ == "CNAME" {
		if answer != "" && !strings.HasSuffix(answer, ".") {
			answer += "."
		}
	}
	if answer == "" {
		switch typ {
		case "A":
			return "", typ, true, "", "IPv4AddressCannotBeEmpty"
		case "AAAA":
			return "", typ, true, "", "IPv6AddressCannotBeEmpty"
		case "CNAME":
			return "", typ, true, "", "TargetCannotBeEmpty"
		case "ALIESAIPS":
			return "", typ, true, "", "AliESAIPS CannotBeEmpty"
		default:
			return "", typ, true, "", "ContentCannotBeEmpty"
		}
	}
	return answer, typ, true, "", ""
}

func ddnsRecordCallbackVars(t *ddnsTask, info *ddnsInfo, rec *ddnsSyncRecord, typ, answer string) map[string]string {
	m := map[string]string{
		"ip":         answer,
		"domain":     ddnsDomainOfRecord(rec),
		"recordType": typ,
		"ttl":        "",
		"answer":     answer,
	}
	if ttl := rec.ttlValue(); ttl != "" && ttl != "0" {
		m["ttl"] = ttl
	}
	if info != nil {
		if info.ipv4Addr != "" {
			m["ipv4Addr"] = info.ipv4Addr
		}
		if info.ipv6Addr != "" {
			m["ipv6Addr"] = info.ipv6Addr
		}
	}
	return m
}

func ddnsRenderHeaderLines(lines []string, vars map[string]string, replaceUnknown bool) (headers map[string]string, basicUser, basicPass string, err error) {
	headers = map[string]string{}
	for idx, raw := range lines {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		ci := strings.Index(entry, ":")
		if ci < 0 {
			return nil, "", "", fmt.Errorf("invalid webhook header at entry %d", idx+1)
		}
		name := strings.TrimSpace(entry[:ci])
		value := strings.TrimSpace(entry[ci+1:])
		if name == "" {
			return nil, "", "", fmt.Errorf("invalid webhook header at entry %d", idx+1)
		}
		if replaceUnknown {
			value = ddnsReplaceCallbackString(value, vars)
		}
		if strings.EqualFold(name, "BasicAuthUserName") {
			basicUser = value
			continue
		}
		if strings.EqualFold(name, "BasicAuthPassword") {
			basicPass = value
			continue
		}
		headers[name] = value
	}
	return headers, basicUser, basicPass, nil
}

func ddnsCallbackExec(ctx context.Context, t *ddnsTask, vars map[string]string) (string, error) {
	cb := t.DNS.Callback
	if cb == nil {
		cb = &ddnsCallbackConfig{}
	}
	rawURL := ddnsReplaceCallbackString(cb.URL, vars)
	method := strings.ToLower(strings.TrimSpace(cb.Method))
	switch method {
	case "get", "post", "put", "delete":
	default:
		return "", fmt.Errorf("Callback error[%s]：未支持的Callback请求方法:%s", rawURL, cb.Method)
	}
	headers, basicUser, basicPass, err := ddnsRenderHeaderLines(cb.Headers, vars, true)
	if err != nil {
		return "", fmt.Errorf("Callback error[%s]：%v", rawURL, err)
	}
	bodyStr := ddnsReplaceCallbackString(cb.RequestBody, vars)
	var body io.Reader
	if (method == "post" || method == "put") && bodyStr != "" {
		body = strings.NewReader(bodyStr)
	} else if method == "post" || method == "put" {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), rawURL, body)
	if err != nil {
		return "", fmt.Errorf("Callback error[%s]：%v", rawURL, err)
	}
	if method == "get" || method == "delete" {
		req.Body = nil
	}
	ua := ddnsCallbackUA
	if headers["User-Agent"] != "" {
		ua = headers["User-Agent"]
	}
	req.Header.Set("User-Agent", ua)
	contentType := headers["Content-Type"]
	for k, v := range headers {
		if strings.EqualFold(k, "User-Agent") || strings.EqualFold(k, "Content-Type") {
			continue
		}
		req.Header.Set(k, v)
	}
	if (method == "post" || method == "put") && contentType == "" {
		contentType = "text/plain"
	}
	if (method == "post" || method == "put") && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if basicUser != "" || basicPass != "" {
		raw := basicUser + ":" + basicPass
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(raw)))
	}
	timeout := time.Duration(t.HttpClientTimeout) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{DisableKeepAlives: true}
	dialer := &net.Dialer{Timeout: timeout}
	tr.DialContext = dialer.DialContext
	if t.DNS.HttpClientProxyType != "" && t.DNS.HttpClientProxyAddr != "" {
		pu := &url.URL{Scheme: t.DNS.HttpClientProxyType, Host: t.DNS.HttpClientProxyAddr}
		if t.DNS.HttpClientProxyUser != "" || t.DNS.HttpClientProxyPassword != "" {
			pu.User = url.UserPassword(t.DNS.HttpClientProxyUser, t.DNS.HttpClientProxyPassword)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	client := ddnsBuildHTTPClient(tr, timeout, t.InsecureSkipVerify)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Callback error[%s]：%v", rawURL, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", fmt.Errorf("Callback error[%s]：%v", rawURL, err)
	}
	respBody := string(respBytes)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("callback failed:\n statusCode:%d\n%s", resp.StatusCode, respBody)
	}
	if !cb.DisableCallbackSuccessContentCheck {
		matched := false
		for _, pat := range cb.CallbackSuccessContent {
			want := ddnsReplaceCallbackString(pat, vars)
			if strings.Contains(respBody, want) {
				matched = true
				break
			}
		}
		if !matched {
			return "", fmt.Errorf("callback failed:\n%s", respBody)
		}
	}
	return respBody, nil
}

func (m *ddnsManager) syncTask(ctx context.Context, t *ddnsTask, manual bool) {
	if t == nil || t.info == nil {
		return
	}
	if !t.info.syncMu.TryLock() {
		return
	}
	info := t.info
	defer func() {
		info.mu.Lock()
		info.queryingV4 = false
		info.queryingV6 = false
		info.mu.Unlock()
		info.syncMu.Unlock()
	}()
	if t.DNS == nil || !strings.EqualFold(strings.TrimSpace(t.DNS.Name), "callback") {
		// External DNS providers require live vendor APIs; mark records failed
		// with a clear message rather than silently succeeding.
		providerName := ""
		if t.DNS != nil {
			providerName = t.DNS.Name
		}
		now := ddnsNowDash()
		for _, rec := range t.Records {
			if rec == nil || rec.Disable {
				continue
			}
			m.setRecordStatus(rec, "SYNC_FAILURE", "DNS provider runtime unavailable: "+providerName)
		}
		info.lastSyncTime = now
		info.syncTimes = capSlice(append(info.syncTimes, now), 15)
		return
	}
	timeout := time.Duration(t.HttpClientTimeout) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	syncCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := ddnsNow()
	info.syncStart = time.Now()
	startStr := start.Format("2006-01-02 15:04:05")
	info.lastSyncTime = startStr
	interval := t.Intervals
	if interval < 30 {
		interval = 30
	}
	info.nextSyncTime = start.Add(time.Duration(interval) * time.Second).Format("2006-01-02 15:04:05")
	info.syncTimes = capSlice(append(info.syncTimes, startStr), 15)

	if t.V4QueryIPEnable {
		info.queryingV4 = true
		ip, errMsg := m.getTaskIP(syncCtx, t, 4)
		info.queryingV4 = false
		if errMsg != "" {
			info.ipv4Err = errMsg
			info.ipv4Addr = ""
			m.addLog("所有 IPv4 公网 IP 查询接口均失败，任务："+t.TaskName, "warn")
		} else {
			info.ipv4Err = ""
			if ip != "" && ip != info.ipv4Addr {
				info.ipv4Addr = ip
				info.ipv4History = capSlice(append(info.ipv4History, ddnsIPHistory{IPaddr: ip, RecordTime: startStr}), 15)
			} else if ip != "" {
				info.ipv4Addr = ip
			}
		}
	}
	if t.V6QueryIPEnable {
		info.queryingV6 = true
		ip, errMsg := m.getTaskIP(syncCtx, t, 6)
		info.queryingV6 = false
		if errMsg != "" {
			info.ipv6Err = errMsg
			info.ipv6Addr = ""
			m.addLog("所有 IPv6 公网 IP 查询接口均失败，任务："+t.TaskName, "warn")
		} else {
			info.ipv6Err = ""
			if ip != "" && ip != info.ipv6Addr {
				info.ipv6Addr = ip
				info.ipv6History = capSlice(append(info.ipv6History, ddnsIPHistory{IPaddr: ip, RecordTime: startStr}), 15)
			} else if ip != "" {
				info.ipv6Addr = ip
			}
		}
	}

	vars := map[string]string{}
	if info.ipv4Addr != "" {
		vars["ipv4Addr"] = info.ipv4Addr
	}
	if info.ipv6Addr != "" {
		vars["ipv6Addr"] = info.ipv6Addr
	}
	if t.V1TaskType == "IPv4" {
		if info.ipv4Addr != "" {
			vars["ipAddr"] = info.ipv4Addr
		}
	} else {
		if info.ipv6Addr != "" {
			vars["ipAddr"] = info.ipv6Addr
		}
	}

	for _, rec := range t.Records {
		if rec == nil || rec.Disable {
			continue
		}
		if syncCtx.Err() != nil {
			m.setRecordStatus(rec, "SYNC_CANCELED", "")
			continue
		}
		if rec.meta == nil {
			rec.meta = &ddnsRecordMeta{firstSync: true}
		}
		answer, typ, supported, missing, emptyErr := ddnsRecordAnswer(rec, vars)
		if missing != "" {
			m.setRecordStatus(rec, "SYNC_FAILURE", "VariableNotFound {"+missing+"}")
			continue
		}
		if !supported {
			m.setRecordStatus(rec, "SYNC_FAILURE", "unsupportConvertRecordType")
			continue
		}
		if emptyErr != "" {
			m.setRecordStatus(rec, "SYNC_FAILURE", emptyErr)
			continue
		}
		if typ == "A" || typ == "AAAA" {
			rec.meta.desiredValues = []string{answer}
		} else {
			rec.meta.desiredValues = nil
		}
		cbVars := ddnsRecordCallbackVars(t, info, rec, typ, answer)
		_, err := ddnsCallbackExec(syncCtx, t, cbVars)
		if err != nil {
			if ctx.Err() != nil || syncCtx.Err() != nil {
				m.setRecordStatus(rec, "SYNC_CANCELED", "")
			} else {
				m.setRecordStatus(rec, "SYNC_FAILURE", err.Error())
			}
			continue
		}
		rec.meta.firstSync = false
		nowStr := ddnsNowDash()
		rec.meta.lastRecord = []ddnsRecordValue{{Record: answer, Info: ""}}
		rec.meta.recordHistory = capSlice(append(rec.meta.recordHistory, ddnsRecordHistory{
			Records: []ddnsValueItem{{Value: answer, Info: ""}},
			Time:    nowStr,
		}), 10)
		m.setRecordStatus(rec, "SYNC_SUCCESS", "")
	}

	// Webhooks run even if some records failed.
	if t.WebhookEnable && strings.TrimSpace(t.WebhookURL) != "" {
		m.execTaskWebhook(t, info, vars)
	}
	if t.GlobalWebhook && t.info != nil {
		m.execGlobalWebhook(t, info, vars)
	}
}

func ddnsBuildHTTPClient(tr *http.Transport, timeout time.Duration, insecure bool) *http.Client {
	if insecure {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = ddnsInsecureTLSConfig()
		} else {
			tr.TLSClientConfig.InsecureSkipVerify = true
		}
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// ddnsTaskEnable updates the enabled flag and runner; used by API handlers.
func (m *ddnsManager) setTaskEnabled(key string, enable bool) (bool, string) {
	m.mu.Lock()
	t := m.getTaskByKeyLocked(key)
	if t == nil {
		m.mu.Unlock()
		return false, "ItemNotFoundForKey " + key
	}
	wasEnabled := t.Enable
	t.Enable = enable
	if enable {
		for _, rec := range t.Records {
			if rec != nil && !rec.Disable {
				m.setRecordStatus(rec, "", "")
			}
		}
	} else {
		if t.info != nil {
			t.info.nextSyncTime = ""
		}
		if wasEnabled {
			for _, rec := range t.Records {
				if rec != nil && !rec.Disable {
					m.setRecordStatus(rec, "", "")
				}
			}
		}
	}
	m.saveLocked()
	if enable {
		if m.cfg.Enable {
			m.stopRunnerLocked(key)
			m.startRunnerLocked(t)
		} else {
			m.stopRunnerLocked(key)
		}
	} else {
		m.stopRunnerLocked(key)
	}
	m.mu.Unlock()
	return true, ""
}
