package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type ddnsRouterProtocol struct {
	ID              string `json:"id"`
	Authentication  string `json:"authentication"`
	Families        []int  `json:"families"`
	AddressMode     string `json:"addressMode"`
	IPv6Neighbors   bool   `json:"ipv6Neighbors,omitempty"`
	IPv6LANPrefixes bool   `json:"ipv6LANPrefixes,omitempty"`
}

type ddnsRouterProvider struct {
	ID        string               `json:"id"`
	Protocols []ddnsRouterProtocol `json:"protocols"`
}

func routerProvidersCatalog() []ddnsRouterProvider {
	return []ddnsRouterProvider{
		{ID: "ikuai", Protocols: []ddnsRouterProtocol{
			{ID: "web", Authentication: "password", Families: []int{4, 6}, AddressMode: "primary", IPv6Neighbors: true, IPv6LANPrefixes: true},
			{ID: "api", Authentication: "token", Families: []int{4}, AddressMode: "primary"},
		}},
		{ID: "openwrt", Protocols: []ddnsRouterProtocol{
			{ID: "ubus", Authentication: "password", Families: []int{4, 6}, AddressMode: "all", IPv6Neighbors: true, IPv6LANPrefixes: true},
			{ID: "ssh", Authentication: "password", Families: []int{4, 6}, AddressMode: "all", IPv6Neighbors: true, IPv6LANPrefixes: true},
		}},
		{ID: "routeros", Protocols: []ddnsRouterProtocol{
			{ID: "api", Authentication: "password", Families: []int{4, 6}, AddressMode: "all", IPv6Neighbors: true, IPv6LANPrefixes: true},
			{ID: "api-ssl", Authentication: "password", Families: []int{4, 6}, AddressMode: "all", IPv6Neighbors: true, IPv6LANPrefixes: true},
			{ID: "rest", Authentication: "password", Families: []int{4, 6}, AddressMode: "all", IPv6Neighbors: true, IPv6LANPrefixes: true},
			{ID: "ssh", Authentication: "password", Families: []int{4, 6}, AddressMode: "all", IPv6Neighbors: true, IPv6LANPrefixes: true},
		}},
		{ID: "xiaomi", Protocols: []ddnsRouterProtocol{
			{ID: "web", Authentication: "password-only", Families: []int{4, 6}, AddressMode: "primary"},
			{ID: "ssh", Authentication: "password", Families: []int{4, 6}, AddressMode: "all", IPv6Neighbors: true, IPv6LANPrefixes: true},
		}},
	}
}

func routerProviderCatalogInfo(provider, protocol string) (ddnsRouterProtocol, bool, bool) {
	for _, p := range routerProvidersCatalog() {
		if p.ID == provider {
			for _, pr := range p.Protocols {
				if pr.ID == protocol {
					return pr, true, true
				}
			}
			return ddnsRouterProtocol{}, true, false
		}
	}
	return ddnsRouterProtocol{}, false, false
}

type ddnsRouterAddress struct {
	Interface string `json:"interface,omitempty"`
	Family    int    `json:"family"`
	IP        string `json:"ip"`
	Prefix    string `json:"prefix,omitempty"`
	Label     string `json:"label,omitempty"`
	Primary   bool   `json:"primary,omitempty"`
}

type ddnsRouterInspection struct {
	Interfaces []any               `json:"interfaces,omitempty"`
	Addresses  []ddnsRouterAddress `json:"addresses,omitempty"`
	Neighbors  []any               `json:"neighbors,omitempty"`
}

type ddnsRouterError struct {
	Code string
	Err  error
}

func (e *ddnsRouterError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return e.Code
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "RouterUnavailable"
}

func ddnsRouterErr(code string) error { return &ddnsRouterError{Code: code} }

func routerValidateConnection(conn ddnsRouterIPConnection, family int) error {
	if conn.Provider == "" {
		return ddnsRouterErr("RouterFamilyUnsupported")
	}
	pr, providerExists, protocolExists := routerProviderCatalogInfo(conn.Provider, conn.Protocol)
	if !providerExists {
		return ddnsRouterErr("RouterFamilyUnsupported")
	}
	if conn.Protocol == "" || !protocolExists {
		return ddnsRouterErr("RouterFamilyUnsupported")
	}
	if family != 0 {
		supported := false
		for _, f := range pr.Families {
			if f == family {
				supported = true
				break
			}
		}
		if !supported {
			return ddnsRouterErr("RouterFamilyUnsupported")
		}
	}
	switch pr.Authentication {
	case "password":
		if conn.Username == "" || conn.Password == "" {
			return ddnsRouterErr("RouterInvalidConfig")
		}
	case "password-only":
		if conn.Password == "" {
			return ddnsRouterErr("RouterInvalidConfig")
		}
	case "token":
		if conn.Token == "" {
			return ddnsRouterErr("RouterInvalidConfig")
		}
	}
	if conn.Endpoint == "" {
		return ddnsRouterErr("RouterInvalidConfig")
	}
	switch conn.Protocol {
	case "web", "ubus", "rest":
		u, err := url.Parse(conn.Endpoint)
		if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return ddnsRouterErr("RouterInvalidConfig")
		}
	case "api":
		if conn.Provider == "ikuai" {
			u, err := url.Parse(conn.Endpoint)
			if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return ddnsRouterErr("RouterInvalidConfig")
			}
		} else if strings.Contains(conn.Endpoint, "://") {
			return ddnsRouterErr("RouterInvalidConfig")
		}
	case "api-ssl":
		if strings.Contains(conn.Endpoint, "://") {
			return ddnsRouterErr("RouterInvalidConfig")
		}
	case "ssh":
		ep := strings.TrimPrefix(conn.Endpoint, "ssh://")
		if strings.Contains(ep, "://") {
			return ddnsRouterErr("RouterInvalidConfig")
		}
		if strings.TrimSpace(conn.SSHHostKey) != "" {
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(conn.SSHHostKey))); err != nil {
				return ddnsRouterErr("RouterInvalidConfig")
			}
		}
	}
	return nil
}
func ddnsRouterEndpointURL(conn ddnsRouterIPConnection, path string) string {
	base := strings.TrimRight(conn.Endpoint, "/")
	return base + path
}

func ddnsRouterHTTPClient(insecure bool, timeout time.Duration) *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, DisableKeepAlives: true}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func ddnsRouterDoJSON(ctx context.Context, client *http.Client, method, rawURL string, body any, headers map[string]string) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, b, nil
}

func ddnsInspectRouter(ctx context.Context, conn ddnsRouterIPConnection) (*ddnsRouterInspection, error) {
	timeout := 8 * time.Second
	client := ddnsRouterHTTPClient(conn.InsecureSkipVerify, timeout)
	switch conn.Provider {
	case "ikuai":
		if conn.Protocol == "web" {
			return ddnsInspectIkuaiWeb(ctx, client, conn)
		}
		if conn.Protocol == "api" {
			return ddnsInspectIkuaiAPI(ctx, client, conn)
		}
		return nil, ddnsRouterErr("RouterInvalidConfig")
	case "openwrt":
		if conn.Protocol == "ubus" {
			return ddnsInspectOpenWrtUbus(ctx, client, conn)
		}
		return nil, ddnsRouterErr("RouterUnavailable")
	case "routeros":
		if conn.Protocol == "rest" {
			return ddnsInspectRouterOSRest(ctx, client, conn)
		}
		if conn.Protocol == "api" || conn.Protocol == "api-ssl" {
			return ddnsInspectRouterOSAPI(ctx, conn)
		}
		return nil, ddnsRouterErr("RouterUnavailable")
	case "xiaomi":
		if conn.Protocol == "web" {
			return nil, ddnsRouterErr("RouterUnavailable")
		}
		return nil, ddnsRouterErr("RouterUnavailable")
	default:
		return nil, ddnsRouterErr("RouterFamilyUnsupported")
	}
}

func ddnsIkuaiBodyOK(status int, body []byte) (map[string]any, error) {
	if status < 200 || status >= 300 {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	if _, ok := m["Result"]; !ok {
		if _, ok2 := m["code"]; !ok2 {
			if _, ok3 := m["Data"]; !ok3 {
				return nil, ddnsRouterErr("RouterInvalidResponse")
			}
		}
	}
	if rv, ok := m["Result"]; ok {
		if n, ok := rv.(float64); ok && n != 10000 && n != 0 {
			return nil, ddnsRouterErr("RouterPermission")
		}
	}
	return m, nil
}

func ddnsInspectIkuaiWeb(ctx context.Context, client *http.Client, conn ddnsRouterIPConnection) (*ddnsRouterInspection, error) {
	sum := md5.Sum([]byte(conn.Password))
	loginBody := map[string]any{
		"pass":              base64.StdEncoding.EncodeToString([]byte("salt_11" + conn.Username)),
		"passwd":            hex.EncodeToString(sum[:]),
		"remember_password": "",
		"username":          conn.Username,
	}
	status, body, err := ddnsRouterDoJSON(ctx, client, http.MethodPost, ddnsRouterEndpointURL(conn, "/Action/login"), loginBody, nil)
	if err != nil {
		return nil, ddnsRouterErr("RouterUnavailable")
	}
	if _, err := ddnsIkuaiBodyOK(status, body); err != nil {
		return nil, err
	}
	callBody := map[string]any{
		"func_name": "wan",
		"action":    "show",
		"param":     map[string]any{"TYPE": "ver_4_0_0"},
	}
	status, body, err = ddnsRouterDoJSON(ctx, client, http.MethodPost, ddnsRouterEndpointURL(conn, "/Action/call"), callBody, nil)
	if err != nil {
		return nil, ddnsRouterErr("RouterUnavailable")
	}
	m, err := ddnsIkuaiBodyOK(status, body)
	if err != nil {
		return nil, err
	}
	insp := &ddnsRouterInspection{}
	data, _ := m["Data"].([]any)
	for i, item := range data {
		im, ok := item.(map[string]any)
		if !ok {
			continue
		}
		iface := fmt.Sprintf("%v", firstNonNil(im["interface"], im["ifname"], im["name"], i))
		if v := fmt.Sprintf("%v", firstNonNil(im["ip_addr"], im["ip"], "")); v != "" && v != "<nil>" {
			if ip := net.ParseIP(v); ip != nil && ip.To4() != nil {
				insp.Addresses = append(insp.Addresses, ddnsRouterAddress{Interface: iface, Family: 4, IP: ip.To4().String(), Primary: i == 0})
			}
		}
		for _, key := range []string{"ipv6_addr", "ipv6", "ipv6_address"} {
			if v, ok := im[key].(string); ok && v != "" {
				if ip := net.ParseIP(strings.Split(v, "/")[0]); ip != nil && ip.To4() == nil {
					insp.Addresses = append(insp.Addresses, ddnsRouterAddress{Interface: iface, Family: 6, IP: ip.String()})
				}
			}
		}
	}
	return insp, nil
}

func ddnsInspectIkuaiAPI(ctx context.Context, client *http.Client, conn ddnsRouterIPConnection) (*ddnsRouterInspection, error) {
	if conn.Token == "" {
		return nil, ddnsRouterErr("RouterInvalidConfig")
	}
	callBody := map[string]any{"func_name": "wan", "action": "show", "param": map[string]any{"TYPE": "ver_4_0_0"}}
	status, body, err := ddnsRouterDoJSON(ctx, client, http.MethodPost, ddnsRouterEndpointURL(conn, "/Action/call"), callBody, map[string]string{"Authorization": "Bearer " + conn.Token})
	if err != nil {
		return nil, ddnsRouterErr("RouterUnavailable")
	}
	m, err := ddnsIkuaiBodyOK(status, body)
	if err != nil {
		return nil, err
	}
	insp := &ddnsRouterInspection{}
	if data, ok := m["Data"].([]any); ok {
		for i, item := range data {
			if im, ok := item.(map[string]any); ok {
				if v, ok := im["ip_addr"].(string); ok && v != "" {
					if ip := net.ParseIP(v); ip != nil && ip.To4() != nil {
						insp.Addresses = append(insp.Addresses, ddnsRouterAddress{Interface: fmt.Sprintf("%v", firstNonNil(im["interface"], i)), Family: 4, IP: ip.To4().String(), Primary: i == 0})
					}
				}
			}
		}
	}
	return insp, nil
}

func ddnsInspectOpenWrtUbus(ctx context.Context, client *http.Client, conn ddnsRouterIPConnection) (*ddnsRouterInspection, error) {
	login := map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "call",
		"params": []any{"00000000000000000000000000000000", "session", "login", map[string]any{"password": conn.Password, "username": conn.Username}},
	}
	status, body, err := ddnsRouterDoJSON(ctx, client, http.MethodPost, ddnsRouterEndpointURL(conn, "/ubus"), login, nil)
	if err != nil {
		return nil, ddnsRouterErr("RouterUnavailable")
	}
	if status < 200 || status >= 300 {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	var resp struct {
		Result []json.RawMessage `json:"result"`
		Error  any               `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	if len(resp.Result) < 2 {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	var code int
	if err := json.Unmarshal(resp.Result[0], &code); err != nil {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	if code != 0 {
		return nil, ddnsRouterErr("RouterPermission")
	}
	var loginData map[string]any
	if err := json.Unmarshal(resp.Result[1], &loginData); err != nil {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	session, _ := loginData["ubus_rpc_session"].(string)
	if session == "" {
		return nil, ddnsRouterErr("RouterPermission")
	}
	call := map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "call",
		"params": []any{session, "network.interface", "dump", map[string]any{}},
	}
	status, body, err = ddnsRouterDoJSON(ctx, client, http.MethodPost, ddnsRouterEndpointURL(conn, "/ubus"), call, nil)
	if err != nil {
		return nil, ddnsRouterErr("RouterUnavailable")
	}
	if status < 200 || status >= 300 {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	if len(resp.Result) < 2 {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	if err := json.Unmarshal(resp.Result[0], &code); err != nil {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	if code != 0 {
		return nil, ddnsRouterErr("RouterPermission")
	}
	var dump struct {
		Interfaces []map[string]any `json:"interface"`
	}
	if err := json.Unmarshal(resp.Result[1], &dump); err != nil {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	insp := &ddnsRouterInspection{}
	for i, iface := range dump.Interfaces {
		name, _ := iface["interface"].(string)
		if name == "" {
			name, _ = iface["device"].(string)
		}
		if v4, ok := iface["ipv4-address"].([]any); ok {
			for _, item := range v4 {
				if im, ok := item.(map[string]any); ok {
					if addr, _ := im["address"].(string); addr != "" {
						if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil {
							insp.Addresses = append(insp.Addresses, ddnsRouterAddress{Interface: name, Family: 4, IP: ip.To4().String(), Prefix: fmt.Sprintf("%v", im["mask"]), Primary: i == 0})
						}
					}
				}
			}
		}
		if v6, ok := iface["ipv6-address"].([]any); ok {
			for _, item := range v6 {
				if im, ok := item.(map[string]any); ok {
					if addr, _ := im["address"].(string); addr != "" {
						if ip := net.ParseIP(addr); ip != nil && ip.To4() == nil {
							insp.Addresses = append(insp.Addresses, ddnsRouterAddress{Interface: name, Family: 6, IP: ip.String(), Prefix: fmt.Sprintf("%v", im["mask"])})
						}
					}
				}
			}
		}
	}
	return insp, nil
}

func ddnsInspectRouterOSRest(ctx context.Context, client *http.Client, conn ddnsRouterIPConnection) (*ddnsRouterInspection, error) {
	base := strings.TrimRight(conn.Endpoint, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/rest/ip/address", nil)
	if err != nil {
		return nil, ddnsRouterErr("RouterInvalidConfig")
	}
	req.SetBasicAuth(conn.Username, conn.Password)
	resp, err := client.Do(req)
	if err != nil {
		return nil, ddnsRouterErr("RouterUnavailable")
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	var items []map[string]any
	if err := json.Unmarshal(b, &items); err != nil {
		return nil, ddnsRouterErr("RouterInvalidResponse")
	}
	insp := &ddnsRouterInspection{}
	for i, it := range items {
		addr, _ := it["address"].(string)
		if addr == "" {
			continue
		}
		ipPart := strings.Split(addr, "/")[0]
		ip := net.ParseIP(ipPart)
		if ip == nil {
			continue
		}
		fam := 6
		if ip.To4() != nil {
			fam = 4
			ipPart = ip.To4().String()
		} else {
			ipPart = ip.String()
		}
		iface, _ := it["interface"].(string)
		insp.Addresses = append(insp.Addresses, ddnsRouterAddress{Interface: iface, Family: fam, IP: ipPart, Primary: i == 0})
	}
	return insp, nil
}

func ddnsInspectRouterOSAPI(ctx context.Context, conn ddnsRouterIPConnection) (*ddnsRouterInspection, error) {
	ep := conn.Endpoint
	ep = strings.TrimPrefix(ep, "tcp://")
	ep = strings.TrimPrefix(ep, "api://")
	ep = strings.TrimPrefix(ep, "api-ssl://")
	if _, _, err := net.SplitHostPort(ep); err != nil {
		port := "8728"
		if conn.Protocol == "api-ssl" {
			port = "8729"
		}
		ep = net.JoinHostPort(strings.Trim(ep, "[]"), port)
	}
	timeout := 3 * time.Second
	var d net.Dialer
	d.Timeout = timeout
	c, err := d.DialContext(ctx, "tcp", ep)
	if err != nil {
		return nil, ddnsRouterErr("RouterUnavailable")
	}
	c.Close()
	return nil, ddnsRouterErr("RouterUnavailable")
}

func ddnsQueryRouterIP(ctx context.Context, src *ddnsRouterIPSource, family int) (string, error) {
	if src == nil {
		return "", ddnsRouterErr("RouterInvalidConfig")
	}
	if err := routerValidateConnection(src.Connection, family); err != nil {
		return "", err
	}
	insp, err := ddnsInspectRouter(ctx, src.Connection)
	if err != nil {
		return "", err
	}
	var candidates []ddnsRouterAddress
	for _, a := range insp.Addresses {
		if a.Family == family {
			candidates = append(candidates, a)
		}
	}
	if len(candidates) == 0 {
		return "", ddnsRouterErr("RouterWANNotFound")
	}
	if len(src.WANs) > 0 {
		allowed := map[string]bool{}
		for _, w := range src.WANs {
			if w.Interface != "" {
				allowed[w.Interface] = true
			}
			if w.Label != "" {
				allowed[w.Label] = true
			}
		}
		var filtered []ddnsRouterAddress
		for _, a := range candidates {
			if allowed[a.Interface] || allowed[a.Label] {
				filtered = append(filtered, a)
			}
		}
		if len(filtered) == 0 {
			return "", ddnsRouterErr("RouterWANNotFound")
		}
		candidates = filtered
	}
	for _, a := range candidates {
		if a.Primary {
			return a.IP, nil
		}
	}
	return candidates[0].IP, nil
}

func firstNonNil(vals ...any) any {
	for _, v := range vals {
		if v != nil {
			if s, ok := v.(string); ok && s == "" {
				continue
			}
			return v
		}
	}
	return ""
}

func ddnsRouterSSHHostKey(ctx context.Context, conn ddnsRouterIPConnection) (string, error) {
	pr, providerExists, protocolExists := routerProviderCatalogInfo(conn.Provider, conn.Protocol)
	_ = pr
	if !providerExists || !protocolExists {
		return "", ddnsRouterErr("RouterInvalidConfig")
	}
	if conn.Protocol != "ssh" || conn.Endpoint == "" {
		return "", ddnsRouterErr("RouterInvalidConfig")
	}
	ep := strings.TrimPrefix(conn.Endpoint, "ssh://")
	if !strings.Contains(ep, ":") {
		ep = net.JoinHostPort(ep, "22")
	}
	timeout := 5 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", ep)
	if err != nil {
		return "", ddnsRouterErr("RouterUnavailable")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(800 * time.Millisecond))
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if err != nil || n == 0 || !strings.HasPrefix(string(buf[:n]), "SSH-") {
		return "", ddnsRouterErr("RouterUnavailable")
	}
	// We do not complete key exchange without an SSH library; a banner alone
	// cannot yield a host key.
	return "", ddnsRouterErr("RouterUnavailable")
}

var _ = strconv.Itoa
