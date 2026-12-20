package main

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/gdy666/lucky/authprotocol"
)

// npEntryRuleInfo is the reverse-proxy rule status surfaced by
// GET /api/nativepasskey/entries.
type npEntryRuleInfo struct {
	Enabled    bool   `json:"enabled"`
	Error      string `json:"error"`
	ListenIP   string `json:"listenIP"`
	ListenPort int    `json:"listenPort"`
	Name       string `json:"name"`
	RuleKey    string `json:"ruleKey"`
	Running    bool   `json:"running"`
}

// npEntryProviderHooks connects the native passkey module to the reverse proxy
// rule store. It is installed by newServer once the reverse proxy manager has
// been created.
type npEntryProviderHooks struct {
	Catalog       func() ([]npEntryRuleInfo, []authprotocol.NativePasskeyEntry)
	Create        func(ruleKey, subRuleKey, domain string) (string, error)
	UpdateDomains func(ruleKey, subRuleKey string, domains, expected []string) error
}

var npEntryHooks *npEntryProviderHooks

func installNativePasskeyEntryProvider(rp *reverseproxyManager) {
	if rp == nil {
		npEntryHooks = nil
		return
	}
	npEntryHooks = &npEntryProviderHooks{
		Catalog:       rp.npEntryCatalog,
		Create:        rp.npEntryCreate,
		UpdateDomains: rp.npEntryUpdateDomains,
	}
}

func (m *reverseproxyManager) npEntryCatalog() ([]npEntryRuleInfo, []authprotocol.NativePasskeyEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rules := []npEntryRuleInfo{}
	entries := []authprotocol.NativePasskeyEntry{}
	for _, raw := range m.rules {
		rule := rpBuildRuleConfig(raw)
		if !rule.EnableTLS {
			continue
		}
		l, listening := m.listeners[rule.Key]
		running := listening && rule.Enable && l != nil && l.ln != nil && l.srv != nil
		errText := ""
		if msg := m.ruleMessages[rule.Key]; msg != "" {
			netw, addr := rpListenNetwork(rule)
			errText = fmt.Sprintf("[%s][%s]监听启动失败:%s", netw, addr, msg)
		}
		rules = append(rules, npEntryRuleInfo{
			Enabled:    rule.Enable,
			Error:      errText,
			ListenIP:   rule.ListenIP,
			ListenPort: rule.ListenPort,
			Name:       rule.Name,
			RuleKey:    rule.Key,
			Running:    running,
		})
		for _, sub := range rule.SubRules {
			if sub.WebServiceType != "nativePasskeyBridge" {
				continue
			}
			domains := make([]string, 0, len(sub.Domains))
			domains = append(domains, sub.Domains...)
			origins := make([]string, 0, len(domains))
			for _, d := range domains {
				origin := "https://" + d
				if rule.ListenPort != 443 && rule.ListenPort > 0 {
					origin += ":" + strconv.Itoa(rule.ListenPort)
				}
				origins = append(origins, origin)
			}
			entries = append(entries, authprotocol.NativePasskeyEntry{
				RuleKey:    rule.Key,
				RuleName:   rule.Name,
				SubRuleKey: sub.Key,
				Name:       sub.Remark,
				Origins:    origins,
				Domains:    domains,
				Enabled:    sub.Enable,
			})
		}
	}
	return rules, entries
}

// npParseEntryDomain validates and normalizes a domain used by a passkey web
// entry. POST accepts a URL or host[:port]; PUT accepts host[:port] only.
func npParseEntryDomain(raw string, allowScheme bool) (string, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
	}
	host := ""
	if strings.Contains(s, "://") {
		if !allowScheme {
			return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
		}
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
		}
		host = u.Hostname()
	} else {
		if strings.ContainsAny(s, "/?#@\\") {
			return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
		}
		if strings.Contains(s, ":") {
			h, p, ok := strings.Cut(s, ":")
			if !ok || h == "" || p == "" {
				return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
			}
			for i := 0; i < len(p); i++ {
				if p[i] < '0' || p[i] > '9' {
					return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
				}
			}
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
			}
			host = h
		} else {
			host = s
		}
	}
	host = strings.TrimRight(host, ".")
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", false, fmt.Errorf("NativePasskeyEntryInvalid")
	}
	if strings.Contains(host, "*") || net.ParseIP(host) != nil {
		return host, true, nil
	}
	return host, false, nil
}

func npNormalizeExistingDomain(d string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(d), "."))
}

func (m *reverseproxyManager) npDomainUsedElsewhereLocked(ruleKey, subRuleKey, domain string) bool {
	target := npNormalizeExistingDomain(domain)
	for _, raw := range m.rules {
		rk := stringField(raw, "RuleKey")
		pl, _ := raw["ProxyList"].([]any)
		for _, e := range pl {
			sm, ok := e.(map[string]any)
			if !ok {
				continue
			}
			sk := stringField(sm, "Key")
			if rk == ruleKey && sk == subRuleKey {
				continue
			}
			for _, d := range rpStringListString(sm["Domains"]) {
				if npNormalizeExistingDomain(d) == target {
					return true
				}
			}
		}
	}
	return false
}

func (m *reverseproxyManager) npFindSubMapLocked(rule map[string]any, subKey string) (map[string]any, int) {
	pl, _ := rule["ProxyList"].([]any)
	for i, e := range pl {
		if sm, ok := e.(map[string]any); ok && stringField(sm, "Key") == subKey {
			return sm, i
		}
	}
	return nil, -1
}

func (m *reverseproxyManager) npEntryCreate(ruleKey, subRuleKey, rawDomain string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		return "", fmt.Errorf("WebServiceRuleNotFound [%s]", ruleKey)
	}
	rawRule := m.rules[idx]
	rule := rpBuildRuleConfig(rawRule)
	if !rule.EnableTLS {
		return "", fmt.Errorf("NativePasskeyEntryInvalid")
	}
	domain, exactRoot, derr := npParseEntryDomain(rawDomain, true)
	if derr != nil {
		return "", derr
	}
	var sub map[string]any
	if subRuleKey != "" {
		var sidx int
		sub, sidx = m.npFindSubMapLocked(rawRule, subRuleKey)
		if sidx < 0 || sub == nil {
			return "", fmt.Errorf("WebServiceSubRuleNotFound [%s]", subRuleKey)
		}
		if stringField(sub, "WebServiceType") != "nativePasskeyBridge" {
			return "", fmt.Errorf("managed identity entry type changed")
		}
	} else {
		if exactRoot {
			return "", fmt.Errorf("NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]")
		}
		if m.npDomainUsedElsewhereLocked(ruleKey, "", domain) {
			return "", fmt.Errorf("domain is already used by another Web service")
		}
		sk := randomKeyAlphaNum(16)
		for {
			if existing, _ := m.npFindSubMapLocked(rawRule, sk); existing == nil {
				break
			}
			sk = randomKeyAlphaNum(16)
		}
		subIn := map[string]any{
			"Key":             sk,
			"WebServiceType":  "nativePasskeyBridge",
			"Enable":          true,
			"Remark":          "Passkey",
			"Domains":         []any{domain},
			"Locations":       []any{},
			"SafeIPMode":      "whitelist",
			"EnableAccessLog": false,
			"OtherParams":     map[string]any{},
		}
		normSub := rpNormalizeProxy(subIn, m.defaults.DefaultProxy, true, sk)
		normSub["WebServiceType"] = "nativePasskeyBridge"
		normSub["Remark"] = "Passkey"
		normSub["Enable"] = true
		normSub["Domains"] = []any{domain}
		pl, _ := rawRule["ProxyList"].([]any)
		pl = append(pl, normSub)
		rawRule["ProxyList"] = pl
		m.rules[idx] = rawRule
		m.rebuildRuntimeLocked()
		m.reconcileListenersLocked()
		m.saveLocked()
		return sk, nil
	}
	if exactRoot {
		return "", fmt.Errorf("NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]")
	}
	domains := rpStringListString(sub["Domains"])
	for _, d := range domains {
		if npNormalizeExistingDomain(d) == domain {
			return subRuleKey, nil
		}
	}
	if m.npDomainUsedElsewhereLocked(ruleKey, subRuleKey, domain) {
		return "", fmt.Errorf("domain is already used by another Web service")
	}
	if len(domains) >= 256 {
		return "", fmt.Errorf("NativePasskeyEntryDomainLimit")
	}
	out := make([]any, 0, len(domains)+1)
	for _, d := range domains {
		out = append(out, d)
	}
	out = append(out, domain)
	sub["Domains"] = out
	m.rules[idx] = rawRule
	m.rebuildRuntimeLocked()
	m.saveLocked()
	return subRuleKey, nil
}

func (m *reverseproxyManager) npEntryUpdateDomains(ruleKey, subRuleKey string, inDomains, inExpected []string) error {
	if len(inDomains) == 0 {
		return fmt.Errorf("NativePasskeyEntryInvalid")
	}
	normDomains := make([]string, 0, len(inDomains))
	seen := map[string]bool{}
	exactRoot := false
	for _, raw := range inDomains {
		d, root, err := npParseEntryDomain(raw, false)
		if err != nil {
			return err
		}
		if root {
			exactRoot = true
		}
		if !seen[d] {
			seen[d] = true
			normDomains = append(normDomains, d)
		}
	}
	if len(inDomains) > 256 {
		return fmt.Errorf("NativePasskeyEntryDomainLimit")
	}
	normExpected := make([]string, 0, len(inExpected))
	for _, raw := range inExpected {
		d, _, err := npParseEntryDomain(raw, false)
		if err != nil {
			return err
		}
		normExpected = append(normExpected, d)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		return fmt.Errorf("WebServiceRuleNotFound [%s]", ruleKey)
	}
	rawRule := m.rules[idx]
	sub, sidx := m.npFindSubMapLocked(rawRule, subRuleKey)
	if sidx < 0 || sub == nil {
		return fmt.Errorf("WebServiceSubRuleNotFound [%s]", subRuleKey)
	}
	if stringField(sub, "WebServiceType") != "nativePasskeyBridge" {
		return fmt.Errorf("managed identity entry type changed")
	}
	currentRaw := rpStringListString(sub["Domains"])
	current := make([]string, 0, len(currentRaw))
	for _, d := range currentRaw {
		current = append(current, npNormalizeExistingDomain(d))
	}
	if len(normExpected) != len(current) {
		return fmt.Errorf("NativePasskeyEntryDomainsChanged")
	}
	for i := range current {
		if normExpected[i] != current[i] {
			return fmt.Errorf("NativePasskeyEntryDomainsChanged")
		}
	}
	if exactRoot {
		return fmt.Errorf("NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]")
	}
	for _, d := range normDomains {
		if m.npDomainUsedElsewhereLocked(ruleKey, subRuleKey, d) {
			return fmt.Errorf("domain is already used by another Web service")
		}
	}
	out := make([]any, 0, len(normDomains))
	for _, d := range normDomains {
		out = append(out, d)
	}
	sub["Domains"] = out
	m.rules[idx] = rawRule
	m.rebuildRuntimeLocked()
	m.saveLocked()
	return nil
}
