package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ecHTTPRuntime struct {
	URL                 string
	Method              string
	Headers             [][2]string
	Body                string
	ContentType         string
	Authentication      string
	APIKeyHeader        string
	DisableContentCheck bool
	SuccessContents     []string
	TimeoutSeconds      int
	RetryCount          int
	RetryIntervalMs     int
	Network             string
	ProxyType           string
	ProxyAddress        string
	InsecureTLS         bool
}

type ecScriptRuntime struct {
	Script             string
	Arguments          []string
	Environment        map[string]string
	FileEnvironment    map[string]string
	InheritEnvironment []string
	MaxOutputBytes     int
	TimeoutSeconds     int
	WorkingDirectory   string
}

type ecActionResult struct {
	InvocationID  string
	Status        string
	SummaryKey    string
	Output        map[string]any
	Diagnostics   map[string]any
	HTTPStatus    *int
	ExitCode      *int
	OutputSummary string
	ErrorCode     string
	StartedAt     time.Time
	FinishedAt    time.Time
	DurationMS    int64
}

var ecTemplateRefRe = func() *strings.Replacer { return nil }()

func ecScanTemplateRefsText(s string, out map[string]bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		j := i + 1
		if j >= len(s) {
			break
		}
		c := s[j]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
			continue
		}
		k := j
		valid := true
		for k < len(s) && s[k] != '}' {
			ch := s[k]
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-') {
				valid = false
				break
			}
			k++
		}
		if valid && k < len(s) && s[k] == '}' {
			ref := s[j:k]
			if strings.Contains(ref, ".") || ref != "" {
				out[ref] = true
			}
			i = k
		}
	}
}

func ecScanTemplateRefsValue(v any, out map[string]bool) {
	switch x := v.(type) {
	case string:
		ecScanTemplateRefsText(x, out)
	case []any:
		for _, it := range x {
			ecScanTemplateRefsValue(it, out)
		}
	case []string:
		for _, it := range x {
			ecScanTemplateRefsText(it, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ecScanTemplateRefsValue(x[k], out)
		}
	}
}

func (ec *ecManager) ecAllowedTemplateRef(eventType, ref string) bool {
	if _, ok := ec.commonVariables[ref]; ok {
		return true
	}
	if ref == "event.payload" || strings.HasPrefix(ref, "event.labels.") || ref == "event.labels" {
		return true
	}
	spec := ec.ecSpecFor(eventType)
	if spec == nil {
		return false
	}
	name := ref
	if strings.HasPrefix(ref, "event.payload.") {
		name = strings.TrimPrefix(ref, "event.payload.")
	}
	if strings.Contains(name, ".") {
		return false
	}
	for _, v := range spec.Variables {
		if v.Name == name {
			return true
		}
	}
	return false
}

func (ec *ecManager) ecValidateTemplateRefs(eventType string, vals ...any) error {
	refs := map[string]bool{}
	for _, v := range vals {
		ecScanTemplateRefsValue(v, refs)
	}
	for ref := range refs {
		if !ec.ecAllowedTemplateRef(eventType, ref) {
			return fmt.Errorf("unknown template variable %s", ref)
		}
	}
	return nil
}

func ecLookupTemplatePath(ctx map[string]any, path string) (any, bool) {
	parts := strings.Split(path, ".")
	var cur any = ctx
	for _, p := range parts {
		switch m := cur.(type) {
		case map[string]any:
			v, ok := m[p]
			if !ok {
				return nil, false
			}
			cur = v
		case map[string]string:
			v, ok := m[p]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			idx, err := strconv.Atoi(p)
			if err != nil || idx < 0 || idx >= len(m) {
				return nil, false
			}
			cur = m[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func ecTemplateValueString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		return x.String()
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func ecRenderTemplateString(s string, ctx map[string]any) string {
	if !strings.Contains(s, "{") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			b.WriteByte(s[i])
			continue
		}
		j := i + 1
		if j >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		c := s[j]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
			b.WriteByte(s[i])
			continue
		}
		k := j
		valid := true
		for k < len(s) && s[k] != '}' {
			ch := s[k]
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-') {
				valid = false
				break
			}
			k++
		}
		if valid && k < len(s) && s[k] == '}' {
			ref := s[j:k]
			if v, ok := ecLookupTemplatePath(ctx, ref); ok {
				b.WriteString(ecTemplateValueString(v))
				i = k
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func ecRenderTemplateAny(v any, ctx map[string]any) any {
	switch x := v.(type) {
	case string:
		return ecRenderTemplateString(x, ctx)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = ecRenderTemplateAny(x[i], ctx)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = ecRenderTemplateAny(val, ctx)
		}
		return out
	default:
		return v
	}
}

func ecHTTPStoredConfigClone(cfg map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range cfg {
		switch k {
		case "url", "method", "headers", "body", "contentType", "authentication", "apiKeyHeader",
			"disableContentCheck", "successContents", "timeoutSeconds", "retryCount", "retryIntervalMs",
			"network", "proxyType", "proxyAddress", "insecureTls":
			out[k] = v
		}
	}
	return out
}

func ecSecretAllowedKey(typeID, key string) bool {
	switch typeID {
	case "http":
		switch key {
		case "bearerToken", "basicUsername", "basicPassword", "apiKey", "proxyUsername", "proxyPassword":
			return true
		}
	case "script":
		return false
	}
	return false
}

func (ec *ecManager) ecResolveSecretUpdates(typeID string, existingVals map[string]string, existingStates map[string]ecActionSecretState, incoming any) (map[string]string, map[string]ecActionSecretState, error) {
	vals := map[string]string{}
	for k, v := range existingVals {
		vals[k] = v
	}
	states := map[string]ecActionSecretState{}
	for k, v := range existingStates {
		states[k] = v
	}
	if incoming == nil {
		return vals, states, nil
	}
	m, ok := incoming.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("invalid secrets")
	}
	now := ecNowUTC()
	for key, raw := range m {
		if !ecSecretAllowedKey(typeID, key) {
			return nil, nil, fmt.Errorf("unknown secret %s", key)
		}
		action := "replace"
		val := ""
		switch x := raw.(type) {
		case string:
			val = x
		case map[string]any:
			action = strings.TrimSpace(ecString(x["action"]))
			if action == "" {
				action = "replace"
			}
			val = ecString(x["value"])
		case nil:
			action = "keep"
		default:
			return nil, nil, fmt.Errorf("invalid secret update")
		}
		switch action {
		case "keep":
			// retain existing
		case "clear":
			delete(vals, key)
			delete(states, key)
		case "replace":
			if val == "" {
				if _, exists := vals[key]; exists {
					// keep existing when empty value supplied on update
				} else {
					return nil, nil, fmt.Errorf("empty secret %s", key)
				}
			} else {
				vals[key] = val
				prev := states[key]
				states[key] = ecActionSecretState{Version: prev.Version + 1, RotatedAt: now}
			}
		default:
			return nil, nil, fmt.Errorf("invalid secret action")
		}
	}
	return vals, states, nil
}

func ecStringFromAnyDefault(v any, def string) (string, bool) {
	if v == nil {
		return def, true
	}
	s, ok := v.(string)
	return s, ok
}

func (ec *ecManager) ecParseActionConfig(typeID string, cfg map[string]any, secretVals map[string]string, eventType string) (map[string]any, any, error) {
	if cfg == nil {
		return nil, nil, errors.New("config required")
	}
	switch typeID {
	case "http":
		return ec.ecParseHTTPConfig(cfg, secretVals, eventType)
	case "script":
		return ec.ecParseScriptConfig(cfg, secretVals, eventType)
	}
	return nil, nil, errors.New("unknown action type")
}

func (ec *ecManager) ecParseHTTPConfig(cfg map[string]any, secretVals map[string]string, eventType string) (map[string]any, any, error) {
	allowed := map[string]bool{
		"url": true, "method": true, "headers": true, "body": true, "contentType": true,
		"authentication": true, "apiKeyHeader": true, "disableContentCheck": true, "successContents": true,
		"timeoutSeconds": true, "retryCount": true, "retryIntervalMs": true, "network": true,
		"proxyType": true, "proxyAddress": true, "insecureTls": true,
	}
	for k := range cfg {
		if !allowed[k] {
			return nil, nil, fmt.Errorf("unknown config field %s", k)
		}
	}
	if _, exists := secretVals["bearerToken"]; exists {
	} // keys validated during resolution
	urlRaw, ok := cfg["url"].(string)
	if !ok || strings.TrimSpace(urlRaw) == "" || len(urlRaw) > 8192 {
		return nil, nil, errors.New("invalid url")
	}
	method, ok := cfg["method"].(string)
	if !ok {
		return nil, nil, errors.New("invalid method")
	}
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return nil, nil, errors.New("invalid method")
	}
	disableRaw, exists := cfg["disableContentCheck"]
	if !exists {
		return nil, nil, errors.New("disableContentCheck required")
	}
	disable, ok := disableRaw.(bool)
	if !ok {
		return nil, nil, errors.New("invalid disableContentCheck")
	}
	rt := ecHTTPRuntime{URL: urlRaw, Method: method, DisableContentCheck: disable, TimeoutSeconds: 5, Network: "tcp"}
	if rawHeaders, exists := cfg["headers"]; exists && rawHeaders != nil {
		arr, ok := rawHeaders.([]any)
		if !ok {
			return nil, nil, errors.New("invalid headers")
		}
		if len(arr) > 64 {
			return nil, nil, errors.New("too many headers")
		}
		seen := map[string]bool{}
		for _, it := range arr {
			hm, ok := it.(map[string]any)
			if !ok {
				return nil, nil, errors.New("invalid header")
			}
			for k := range hm {
				if k != "name" && k != "value" {
					return nil, nil, errors.New("invalid header field")
				}
			}
			name, ok1 := hm["name"].(string)
			value, ok2 := hm["value"].(string)
			if !ok1 || !ok2 || strings.TrimSpace(name) == "" {
				return nil, nil, errors.New("invalid header")
			}
			lk := strings.ToLower(strings.TrimSpace(name))
			if seen[lk] {
				return nil, nil, errors.New("duplicate header")
			}
			seen[lk] = true
			rt.Headers = append(rt.Headers, [2]string{name, value})
		}
	}
	if rawBody, exists := cfg["body"]; exists && rawBody != nil {
		s, ok := rawBody.(string)
		if !ok || len(s) > 262144 {
			return nil, nil, errors.New("invalid body")
		}
		rt.Body = s
	}
	if rawCT, exists := cfg["contentType"]; exists && rawCT != nil {
		s, ok := rawCT.(string)
		if !ok || len(s) > 256 {
			return nil, nil, errors.New("invalid contentType")
		}
		rt.ContentType = s
	}
	if rawAuth, exists := cfg["authentication"]; exists && rawAuth != nil {
		s, ok := rawAuth.(string)
		if !ok {
			return nil, nil, errors.New("invalid authentication")
		}
		rt.Authentication = s
	}
	switch rt.Authentication {
	case "", "none", "bearer", "basic", "api_key":
	default:
		return nil, nil, errors.New("invalid authentication")
	}
	if rawKeyHeader, exists := cfg["apiKeyHeader"]; exists && rawKeyHeader != nil {
		s, ok := rawKeyHeader.(string)
		if !ok || len(s) > 256 {
			return nil, nil, errors.New("invalid apiKeyHeader")
		}
		rt.APIKeyHeader = s
	}
	if rt.Authentication == "api_key" && rt.APIKeyHeader == "" {
		rt.APIKeyHeader = "X-API-Key"
	}
	if rawSC, exists := cfg["successContents"]; exists && rawSC != nil {
		arr, ok := rawSC.([]any)
		if !ok {
			return nil, nil, errors.New("invalid successContents")
		}
		if len(arr) > 32 {
			return nil, nil, errors.New("too many successContents")
		}
		for _, it := range arr {
			s, ok := it.(string)
			if !ok || s == "" {
				return nil, nil, errors.New("invalid successContent")
			}
			rt.SuccessContents = append(rt.SuccessContents, s)
		}
	}
	if rt.SuccessContents == nil {
		rt.SuccessContents = []string{}
	}
	if !disable && len(rt.SuccessContents) == 0 {
		return nil, nil, errors.New("successContents required")
	}
	if v, exists := cfg["timeoutSeconds"]; exists && v != nil {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 1 || n > 600 {
			return nil, nil, errors.New("invalid timeoutSeconds")
		}
		rt.TimeoutSeconds = int(n)
	}
	if v, exists := cfg["retryCount"]; exists && v != nil {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 0 || n > 20 {
			return nil, nil, errors.New("invalid retryCount")
		}
		rt.RetryCount = int(n)
	}
	if v, exists := cfg["retryIntervalMs"]; exists && v != nil {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 0 || n > 300000 {
			return nil, nil, errors.New("invalid retryIntervalMs")
		}
		if rt.RetryCount > 0 && n < 500 {
			return nil, nil, errors.New("invalid retryIntervalMs")
		}
		rt.RetryIntervalMs = int(n)
	}
	if rt.RetryCount > 0 && rt.RetryIntervalMs == 0 {
		rt.RetryIntervalMs = 500
	}
	if v, exists := cfg["network"]; exists && v != nil {
		s, ok := v.(string)
		if !ok || (s != "tcp" && s != "tcp4" && s != "tcp6") {
			return nil, nil, errors.New("invalid network")
		}
		rt.Network = s
	}
	if v, exists := cfg["proxyType"]; exists && v != nil {
		s, ok := v.(string)
		if !ok || (s != "" && s != "http" && s != "https" && s != "socks5") {
			return nil, nil, errors.New("invalid proxyType")
		}
		rt.ProxyType = s
	}
	if v, exists := cfg["proxyAddress"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, nil, errors.New("invalid proxyAddress")
		}
		rt.ProxyAddress = s
	}
	if v, exists := cfg["insecureTls"]; exists && v != nil {
		b, ok := v.(bool)
		if !ok {
			return nil, nil, errors.New("invalid insecureTls")
		}
		rt.InsecureTLS = b
	}
	// Validate required credentials.
	switch rt.Authentication {
	case "bearer":
		if strings.TrimSpace(secretVals["bearerToken"]) == "" {
			return nil, nil, errors.New("bearerToken required")
		}
	case "basic":
		if strings.TrimSpace(secretVals["basicUsername"]) == "" || secretVals["basicPassword"] == "" {
			return nil, nil, errors.New("basic credentials required")
		}
	case "api_key":
		if strings.TrimSpace(secretVals["apiKey"]) == "" {
			return nil, nil, errors.New("apiKey required")
		}
	}
	// Validate URL shape (allow template placeholders)
	if !strings.Contains(rt.URL, "{") {
		u, err := url.Parse(rt.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, nil, errors.New("invalid url scheme")
		}
	} else {
		probe := ecRenderTemplateString(rt.URL, map[string]any{"event": map[string]any{}})
		u, err := url.Parse(probe)
		if err != nil && !strings.HasPrefix(rt.URL, "http://") && !strings.HasPrefix(rt.URL, "https://") {
			return nil, nil, errors.New("invalid url")
		}
		_ = u
		if !strings.HasPrefix(rt.URL, "http://") && !strings.HasPrefix(rt.URL, "https://") {
			return nil, nil, errors.New("invalid url scheme")
		}
	}
	// Template refs validation
	var headerVals []any
	for _, h := range rt.Headers {
		headerVals = append(headerVals, h[1])
	}
	var scVals []any
	for _, s := range rt.SuccessContents {
		scVals = append(scVals, s)
	}
	if err := ec.ecValidateTemplateRefs(eventType, rt.URL, rt.Body, rt.ContentType, headerVals, scVals); err != nil {
		return nil, nil, err
	}
	stored := ecHTTPStoredConfigClone(cfg)
	return stored, &rt, nil
}

func (ec *ecManager) ecParseScriptConfig(cfg map[string]any, secretVals map[string]string, eventType string) (map[string]any, any, error) {
	allowed := map[string]bool{
		"script": true, "arguments": true, "environment": true, "fileEnvironment": true,
		"inheritEnvironment": true, "maxOutputBytes": true, "timeoutSeconds": true, "workingDirectory": true,
	}
	for k := range cfg {
		if !allowed[k] {
			return nil, nil, fmt.Errorf("unknown config field %s", k)
		}
	}
	if len(secretVals) > 0 {
		return nil, nil, errors.New("script action has no secrets")
	}
	script, ok := cfg["script"].(string)
	if !ok || strings.TrimSpace(script) == "" || len(script) > 65536 {
		return nil, nil, errors.New("invalid script")
	}
	rt := ecScriptRuntime{
		Script: script, Environment: map[string]string{}, FileEnvironment: map[string]string{},
		MaxOutputBytes: 65536, TimeoutSeconds: 600,
	}
	if rawArgs, exists := cfg["arguments"]; exists && rawArgs != nil {
		arr, ok := rawArgs.([]any)
		if !ok || len(arr) > 64 {
			return nil, nil, errors.New("invalid arguments")
		}
		for _, it := range arr {
			s, ok := it.(string)
			if !ok || len(s) > 8192 {
				return nil, nil, errors.New("invalid argument")
			}
			rt.Arguments = append(rt.Arguments, s)
		}
	}
	if rt.Arguments == nil {
		rt.Arguments = []string{}
	}
	parseEnv := func(key string) (map[string]string, error) {
		raw, exists := cfg[key]
		if !exists || raw == nil {
			return map[string]string{}, nil
		}
		m, ok := raw.(map[string]any)
		if !ok || len(m) > 128 {
			return nil, errors.New("invalid environment")
		}
		out := map[string]string{}
		for k, v := range m {
			s, ok := v.(string)
			if !ok {
				return nil, errors.New("invalid environment value")
			}
			out[k] = s
		}
		return out, nil
	}
	env, err := parseEnv("environment")
	if err != nil {
		return nil, nil, err
	}
	rt.Environment = env
	fileEnv, err := parseEnv("fileEnvironment")
	if err != nil {
		return nil, nil, err
	}
	rt.FileEnvironment = fileEnv
	if rawInherit, exists := cfg["inheritEnvironment"]; exists && rawInherit != nil {
		arr, ok := rawInherit.([]any)
		if !ok || len(arr) > 128 {
			return nil, nil, errors.New("invalid inheritEnvironment")
		}
		for _, it := range arr {
			s, ok := it.(string)
			if !ok {
				return nil, nil, errors.New("invalid inheritEnvironment")
			}
			rt.InheritEnvironment = append(rt.InheritEnvironment, s)
		}
	}
	if v, exists := cfg["maxOutputBytes"]; exists && v != nil {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 1 || n > 4194304 {
			return nil, nil, errors.New("invalid maxOutputBytes")
		}
		rt.MaxOutputBytes = int(n)
	}
	if v, exists := cfg["timeoutSeconds"]; exists && v != nil {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 1 || n > 600 {
			return nil, nil, errors.New("invalid timeoutSeconds")
		}
		rt.TimeoutSeconds = int(n)
	}
	if v, exists := cfg["workingDirectory"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, nil, errors.New("invalid workingDirectory")
		}
		rt.WorkingDirectory = s
	}
	var vals []any
	vals = append(vals, rt.Script, rt.Arguments, rt.Environment, rt.FileEnvironment, rt.InheritEnvironment, rt.WorkingDirectory)
	if err := ec.ecValidateTemplateRefs(eventType, vals...); err != nil {
		return nil, nil, err
	}
	stored := map[string]any{}
	for k := range allowed {
		if v, exists := cfg[k]; exists {
			stored[k] = v
		}
	}
	return stored, &rt, nil
}

func (ec *ecManager) ecActionFields(rt any, eventMap map[string]any) map[string]any {
	ctx := map[string]any{"event": eventMap}
	switch r := rt.(type) {
	case *ecHTTPRuntime:
		urlS := ecRenderTemplateString(r.URL, ctx)
		bodyS := ecRenderTemplateString(r.Body, ctx)
		ct := ecRenderTemplateString(r.ContentType, ctx)
		headers := map[string]string{}
		hasCT := false
		for _, h := range r.Headers {
			name := ecRenderTemplateString(h[0], ctx)
			val := ecRenderTemplateString(h[1], ctx)
			headers[name] = val
			if strings.EqualFold(name, "content-type") {
				hasCT = true
			}
		}
		if bodyS != "" && !hasCT {
			if ct != "" {
				headers["Content-Type"] = ct
			} else {
				headers["Content-Type"] = "application/json;charset=utf-8"
			}
		}
		sc := make([]string, 0, len(r.SuccessContents))
		for _, s := range r.SuccessContents {
			sc = append(sc, ecRenderTemplateString(s, ctx))
		}
		return map[string]any{
			"authentication":      r.Authentication,
			"body":                bodyS,
			"disableContentCheck": r.DisableContentCheck,
			"headers":             headers,
			"insecureTls":         r.InsecureTLS,
			"method":              r.Method,
			"network":             r.Network,
			"proxyAddress":        r.ProxyAddress,
			"proxyType":           r.ProxyType,
			"retryCount":          r.RetryCount,
			"retryIntervalMs":     r.RetryIntervalMs,
			"successContents":     sc,
			"timeoutSeconds":      r.TimeoutSeconds,
			"url":                 urlS,
		}
	case *ecScriptRuntime:
		args := make([]string, 0, len(r.Arguments))
		for _, a := range r.Arguments {
			args = append(args, ecRenderTemplateString(a, ctx))
		}
		env := map[string]string{}
		for k, v := range r.Environment {
			env[k] = ecRenderTemplateString(v, ctx)
		}
		fileEnv := map[string]string{}
		for k, v := range r.FileEnvironment {
			fileEnv[k] = ecRenderTemplateString(v, ctx)
		}
		var inherit any
		if r.InheritEnvironment != nil {
			inherit = append([]string{}, r.InheritEnvironment...)
		}
		return map[string]any{
			"arguments":          args,
			"environment":        env,
			"fileEnvironment":    fileEnv,
			"inheritEnvironment": inherit,
			"maxOutputBytes":     r.MaxOutputBytes,
			"platform":           "linux",
			"script":             ecRenderTemplateString(r.Script, ctx),
			"timeoutSeconds":     r.TimeoutSeconds,
			"workingDirectory":   ecRenderTemplateString(r.WorkingDirectory, ctx),
		}
	}
	return map[string]any{}
}

func (ec *ecManager) ecActionResourceDTO(inst ecActionInstance) map[string]any {
	cfg := inst.Config
	if cfg == nil {
		cfg = map[string]any{}
	}
	secrets := map[string]any{}
	for k, st := range inst.Secrets {
		secrets[k] = map[string]any{
			"configured": true, "mask": "********", "version": st.Version, "rotatedAt": st.RotatedAt,
		}
	}
	out := map[string]any{
		"id": inst.ID, "version": inst.Version, "typeId": inst.TypeID, "name": inst.Name,
		"enabled": inst.Enabled, "config": cfg, "secrets": secrets,
		"createdAt": inst.CreatedAt, "updatedAt": inst.UpdatedAt,
	}
	if inst.EventType != "" {
		out["eventType"] = inst.EventType
	}
	return out
}

func (ec *ecManager) ecFindActionLocked(id string) *ecActionInstance {
	for i := range ec.state.LocalActions.Instances {
		if ec.state.LocalActions.Instances[i].ID == id {
			return &ec.state.LocalActions.Instances[i]
		}
	}
	return nil
}

func (ec *ecManager) ecActionReferencesLocked(actionID string) []string {
	refs := []string{}
	for _, rule := range ec.state.AutomationRules {
		for _, st := range rule.Steps {
			if ecString(st["kind"]) != "action" {
				continue
			}
			am := ecMapStringAny(st["action"])
			if ecString(am["localActionId"]) == actionID {
				stepID := ecString(st["id"])
				if stepID != "" {
					refs = append(refs, "event:automation-step:"+stepID)
				}
			}
		}
	}
	sort.Strings(refs)
	return refs
}

func (ec *ecManager) ecActionImpactTokenLocked(inst *ecActionInstance) (string, []string) {
	refs := ec.ecActionReferencesLocked(inst.ID)
	secretKeys := make([]string, 0, len(inst.Secrets))
	for k := range inst.Secrets {
		secretKeys = append(secretKeys, k)
	}
	sort.Strings(secretKeys)
	payload := map[string]any{
		"id": inst.ID, "version": inst.Version, "typeId": inst.TypeID, "name": inst.Name,
		"enabled": inst.Enabled, "eventType": inst.EventType, "config": inst.Config,
		"secrets": secretKeys, "references": refs,
	}
	b, _ := json.Marshal(payload)
	return ecSHA256Hex(b), refs
}

func (ec *ecManager) ecActionDefinitionHashLocked(inst *ecActionInstance) string {
	payload := map[string]any{
		"id": inst.ID, "version": inst.Version, "typeId": inst.TypeID, "name": inst.Name,
		"enabled": inst.Enabled, "eventType": inst.EventType, "config": inst.Config,
		"references": ec.ecActionReferencesLocked(inst.ID),
	}
	b, _ := json.Marshal(payload)
	return ecSHA256Hex(b)
}

func (ec *ecManager) handleActionTypes(w http.ResponseWriter, r *http.Request) {
	ecWriteRawJSONResponse(w, ec.actionsTypesRaw)
}

func (ec *ecManager) handleActionInstancesList(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	list := make([]map[string]any, 0, len(ec.state.LocalActions.Instances))
	for _, inst := range ec.state.LocalActions.Instances {
		list = append(list, ec.ecActionResourceDTO(inst))
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"executionReady": true, "list": list, "ret": 0})
}

func (ec *ecManager) ecValidateActionMutationLocked(typeID, name string, enabled bool, eventType string, cfg map[string]any, incomingSecrets any, existing *ecActionInstance, existingVals map[string]string, existingStates map[string]ecActionSecretState) (map[string]any, any, map[string]string, map[string]ecActionSecretState, error) {
	if ec.actionTypesByID[typeID] == nil {
		return nil, nil, nil, nil, errors.New("unknown action type")
	}
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 128 {
		return nil, nil, nil, nil, errors.New("invalid name")
	}
	for i := range ec.state.LocalActions.Instances {
		inst := &ec.state.LocalActions.Instances[i]
		if existing != nil && inst.ID == existing.ID {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(inst.Name), name) {
			return nil, nil, nil, nil, errors.New("duplicate name")
		}
	}
	if eventType != "" && ec.ecSpecFor(eventType) == nil {
		return nil, nil, nil, nil, errors.New("unknown event type")
	}
	vals, states, err := ec.ecResolveSecretUpdates(typeID, existingVals, existingStates, incomingSecrets)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	stored, rt, err := ec.ecParseActionConfig(typeID, cfg, vals, eventType)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return stored, rt, vals, states, nil
}

func (ec *ecManager) handleActionInstanceSave(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ec.ecAuditActionFail(w, actor, ip, ua, "eventcenter.action_instance.create", "action_instance", "action_draft_invalid")
		return
	}
	typeID := ecString(body["typeId"])
	name := ecString(body["name"])
	enabled, _ := body["enabled"].(bool)
	eventType := ecString(body["eventType"])
	cfg, _ := body["config"].(map[string]any)
	secretsIn := body["secrets"]
	action := "eventcenter.action_instance.create"
	if id != "" {
		action = "eventcenter.action_instance.update"
	}
	ec.mu.Lock()
	var existing *ecActionInstance
	var existingVals map[string]string
	var existingStates map[string]ecActionSecretState
	if id != "" {
		existing = ec.ecFindActionLocked(id)
		if existing == nil {
			ec.mu.Unlock()
			ecErrorMsg(w, "action_instance_not_found", 1)
			return
		}
		expectedVersion, ok := ecMapNumberInt64(body, "expectedVersion")
		if !ok || uint64(expectedVersion) != existing.Version {
			ec.mu.Unlock()
			ecErrorMsg(w, "action_version_conflict", 1)
			return
		}
		expectedImpact := ecString(body["expectedImpact"])
		curTok, _ := ec.ecActionImpactTokenLocked(existing)
		if expectedImpact == "" || expectedImpact != curTok {
			ec.mu.Unlock()
			ecErrorMsg(w, "action_version_conflict", 1)
			return
		}
		if typeID == "" {
			typeID = existing.TypeID
		}
		if eventType == "" {
			eventType = existing.EventType
		}
		existingVals = ec.state.LocalActions.SecretValues[existing.ID]
		existingStates = existing.Secrets
		stored, _, vals, states, verr := ec.ecValidateActionMutationLocked(typeID, name, enabled, eventType, cfg, secretsIn, existing, existingVals, existingStates)
		if verr != nil {
			ec.ecAuditLocked(actor, ip, ua, action, "action_instance", "failed", map[string]any{"code": "action_draft_invalid"})
			ec.persistLocked()
			ec.mu.Unlock()
			ecErrorMsg(w, "action_draft_invalid", 1)
			return
		}
		now := ecNowUTC()
		existing.TypeID = typeID
		existing.Name = strings.TrimSpace(name)
		existing.Enabled = enabled
		existing.EventType = eventType
		existing.Config = stored
		existing.Secrets = states
		existing.Version++
		existing.UpdatedAt = now
		if vals != nil {
			ec.state.LocalActions.SecretValues[existing.ID] = vals
		}
		res := ec.ecActionResourceDTO(*existing)
		ec.ecAuditLocked(actor, ip, ua, action, "action_instance", "success", nil)
		ec.persistLocked()
		ec.mu.Unlock()
		ecWriteJSON(w, 200, map[string]any{"resource": res, "ret": 0})
		return
	}
	// create
	stored, _, vals, states, verr := ec.ecValidateActionMutationLocked(typeID, name, enabled, eventType, cfg, secretsIn, nil, map[string]string{}, map[string]ecActionSecretState{})
	if verr != nil {
		ec.ecAuditLocked(actor, ip, ua, action, "action_instance", "failed", map[string]any{"code": "action_draft_invalid"})
		ec.persistLocked()
		ec.mu.Unlock()
		ecErrorMsg(w, "action_draft_invalid", 1)
		return
	}
	now := ecNowUTC()
	inst := ecActionInstance{
		ID: "event_action_" + randomHex(12), Version: 1, TypeID: typeID, Name: strings.TrimSpace(name),
		Enabled: enabled, EventType: eventType, Config: stored, Secrets: states,
		CreatedAt: now, UpdatedAt: now,
	}
	ec.state.LocalActions.Instances = append(ec.state.LocalActions.Instances, inst)
	ec.state.LocalActions.Version++
	if vals != nil {
		ec.state.LocalActions.SecretValues[inst.ID] = vals
	}
	res := ec.ecActionResourceDTO(inst)
	ec.ecAuditLocked(actor, ip, ua, action, "action_instance", "success", nil)
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"resource": res, "ret": 0})
}

func (ec *ecManager) ecAuditActionFail(w http.ResponseWriter, actor, ip, ua, action, resourceType, code string) {
	ec.mu.Lock()
	ec.ecAuditLocked(actor, ip, ua, action, resourceType, "failed", map[string]any{"code": code})
	ec.persistLocked()
	ec.mu.Unlock()
	ecErrorMsg(w, code, 1)
}

func (ec *ecManager) handleActionImpact(w http.ResponseWriter, r *http.Request, id string) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	inst := ec.ecFindActionLocked(id)
	if inst == nil {
		ecErrorMsg(w, "action_instance_not_found", 1)
		return
	}
	tok, refs := ec.ecActionImpactTokenLocked(inst)
	ecWriteJSON(w, 200, map[string]any{"impact": map[string]any{
		"references": refs, "complete": true, "version": inst.Version, "token": tok,
	}, "ret": 0})
}

func (ec *ecManager) handleActionInstanceDelete(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	evStr := r.URL.Query().Get("expectedVersion")
	if evStr == "" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ev, err := strconv.ParseUint(evStr, 10, 64)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	idx := -1
	for i := range ec.state.LocalActions.Instances {
		if ec.state.LocalActions.Instances[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		ecErrorMsg(w, "action_instance_not_found", 1)
		return
	}
	if ec.state.LocalActions.Instances[idx].Version != ev {
		ecErrorMsg(w, "action_version_conflict", 1)
		return
	}
	if refs := ec.ecActionReferencesLocked(id); len(refs) > 0 {
		ecErrorMsg(w, "action_instance_referenced", 1)
		return
	}
	ec.state.LocalActions.Instances = append(ec.state.LocalActions.Instances[:idx], ec.state.LocalActions.Instances[idx+1:]...)
	delete(ec.state.LocalActions.SecretValues, id)
	ec.state.LocalActions.Version++
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.action_instance.delete", "action_instance", "success", nil)
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"ret": 0})
}

func (ec *ecManager) ecCollectConfigRefs(cfg map[string]any) map[string]bool {
	refs := map[string]bool{}
	ecScanTemplateRefsValue(cfg, refs)
	return refs
}

func (ec *ecManager) ecActionInputSchema(eventType string, cfg map[string]any) map[string]any {
	refs := ec.ecCollectConfigRefs(cfg)
	props := map[string]any{}
	req := []string{}
	spec := ec.ecSpecFor(eventType)
	for ref := range refs {
		props[ref] = map[string]any{}
		required := ec.commonRequired[ref]
		if !required && spec != nil && strings.HasPrefix(ref, "event.payload.") {
			name := strings.TrimPrefix(ref, "event.payload.")
			for _, v := range spec.Variables {
				if v.Name == name && v.Required {
					required = true
				}
			}
		}
		if required {
			req = append(req, ref)
		}
	}
	sort.Strings(req)
	return map[string]any{"additionalProperties": false, "properties": props, "required": req, "type": "object"}
}

func (ec *ecManager) handleActionDefinitions(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	list := make([]map[string]any, 0, len(ec.state.LocalActions.Instances))
	for i := range ec.state.LocalActions.Instances {
		inst := &ec.state.LocalActions.Instances[i]
		td := ec.actionTypesByID[inst.TypeID]
		if td == nil {
			continue
		}
		def := map[string]any{
			"id": inst.ID, "name": inst.Name, "nameKey": "",
			"descriptionKey": "eventcenter.actions.types." + inst.TypeID + ".description",
			"inputSchema":    ec.ecActionInputSchema(inst.EventType, inst.Config),
			"outputSchema":   td.OutputSchema,
			"risk":           td.Risk,
			"permissions":    td.Permissions,
			"confirmation":   td.Confirmation,
			"timeout":        td.Timeout,
			"idempotency":    td.Idempotency,
			"useContexts":    td.UseContexts,
			"executionRevision": map[string]any{
				"version": inst.Version, "sha256": ec.ecActionDefinitionHashLocked(inst),
			},
		}
		if inst.EventType != "" {
			def["eventType"] = inst.EventType
		}
		entry := map[string]any{
			"definition": def, "kind": "instance", "typeId": inst.TypeID,
			"enabled": inst.Enabled, "version": inst.Version,
		}
		list = append(list, entry)
	}
	ecWriteJSON(w, 200, map[string]any{"list": list, "ret": 0})
}

func (ec *ecManager) handleActionEditorSample(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ec.mu.Lock()
		ec.ecAuditLocked(actor, ip, ua, "eventcenter.action_instance.sample", "action_instance", "failed", map[string]any{"code": "action_sample_invalid"})
		ec.persistLocked()
		ec.mu.Unlock()
		ecErrorMsg(w, "action_sample_invalid", 1)
		return
	}
	eventType := ecString(body["eventType"])
	sampleId := ecString(body["sampleId"])
	env, ok := ec.ecEditorSample(eventType, sampleId)
	ec.mu.Lock()
	if !ok {
		ec.ecAuditLocked(actor, ip, ua, "eventcenter.action_instance.sample", "action_instance", "failed", map[string]any{"code": "action_sample_invalid"})
		ec.persistLocked()
		ec.mu.Unlock()
		ecErrorMsg(w, "action_sample_invalid", 1)
		return
	}
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.action_instance.sample", "action_instance", "success", nil)
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"ret": 0, "sample": env})
}

func (ec *ecManager) handleActionDraftPreview(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "action_draft_invalid", 1)
		return
	}
	instanceID := ecString(body["instanceId"])
	eventType := ecString(body["eventType"])
	sampleID := ecString(body["sampleId"])
	mutation, okMut := body["mutation"].(map[string]any)
	if !okMut || mutation == nil {
		ecErrorMsg(w, "action_draft_invalid", 1)
		return
	}
	sampleMap, okSample := body["sample"].(map[string]any)
	if !okSample || sampleMap == nil {
		ecErrorMsg(w, "action_sample_invalid", 1)
		return
	}
	spec := ec.ecSpecFor(eventType)
	if spec == nil {
		ecErrorMsg(w, "action_sample_invalid", 1)
		return
	}
	if ids := ec.sampleIDs[eventType]; len(ids) > 0 {
		if !ids[sampleID] {
			ecErrorMsg(w, "action_sample_invalid", 1)
			return
		}
	} else if sampleID != "standard" {
		ecErrorMsg(w, "action_sample_invalid", 1)
		return
	}
	sampleEvent, ok := ecExtractEventFromSample(sampleMap)
	if !ok || ecString(sampleEvent["type"]) != eventType {
		ecErrorMsg(w, "action_sample_invalid", 1)
		return
	}
	payload, _ := sampleEvent["payload"].(map[string]any)
	if err := ec.ecValidatePayload(spec, payload); err != nil {
		ecErrorMsg(w, "action_sample_invalid", 1)
		return
	}
	typeID := ecString(mutation["typeId"])
	name := ecString(mutation["name"])
	enabled, _ := mutation["enabled"].(bool)
	mutEventType := ecString(mutation["eventType"])
	if mutEventType == "" {
		mutEventType = eventType
	}
	cfg, _ := mutation["config"].(map[string]any)
	secretsIn := mutation["secrets"]
	ec.mu.Lock()
	var existing *ecActionInstance
	existingVals := map[string]string{}
	existingStates := map[string]ecActionSecretState{}
	if instanceID != "" {
		existing = ec.ecFindActionLocked(instanceID)
		if existing == nil {
			ec.mu.Unlock()
			ecErrorMsg(w, "action_draft_invalid", 1)
			return
		}
		ev, ok := ecMapNumberInt64(mutation, "expectedVersion")
		if !ok || uint64(ev) != existing.Version {
			ec.mu.Unlock()
			ecErrorMsg(w, "action_draft_invalid", 1)
			return
		}
		if typeID == "" {
			typeID = existing.TypeID
		}
		if typeID != existing.TypeID {
			ec.mu.Unlock()
			ecErrorMsg(w, "action_draft_invalid", 1)
			return
		}
		existingVals = ec.state.LocalActions.SecretValues[existing.ID]
		existingStates = existing.Secrets
	}
	stored, rt, vals, _, verr := ec.ecValidateActionMutationLocked(typeID, name, enabled, mutEventType, cfg, secretsIn, existing, existingVals, existingStates)
	if verr != nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "action_draft_invalid", 1)
		return
	}
	fields := ec.ecActionFields(rt, sampleEvent)
	token := randomHex(32)
	expires := ecNowUTC().Add(ecPreviewTTL)
	ec.draftTickets[token] = &ecDraftTicket{
		Token: token, Expires: expires, State: "ready", TypeID: typeID, Config: stored,
		Secrets: vals, Event: sampleEvent, SampleID: sampleID, EventType: mutEventType, InstanceID: instanceID,
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{
		"expiresAt": ecFormatCST(expires), "fields": fields, "ret": 0, "token": token,
	})
}

func (ec *ecManager) handleActionDraftTest(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "action_test_confirmation_required", 1)
		return
	}
	confirmed, _ := body["confirmed"].(bool)
	if !confirmed {
		ecErrorMsg(w, "action_test_confirmation_required", 1)
		return
	}
	token := ecString(body["token"])
	ec.mu.Lock()
	ticket, ok := ec.draftTickets[token]
	if !ok || ticket == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "action_draft_expired", 1)
		return
	}
	if ticket.State == "completed" && ticket.Resource != nil {
		resp := map[string]any{
			"errorCode": ticket.ErrorCode, "invocationId": ticket.InvocationID,
			"resource": ticket.Resource, "ret": 0, "state": "completed",
		}
		ec.mu.Unlock()
		ecWriteJSON(w, 200, resp)
		return
	}
	if ecNowUTC().After(ticket.Expires) {
		ec.mu.Unlock()
		ecErrorMsg(w, "action_draft_expired", 1)
		return
	}
	typeID := ticket.TypeID
	cfg := ecCloneConfigAny(ticket.Config)
	secretVals := map[string]string{}
	for k, v := range ticket.Secrets {
		secretVals[k] = v
	}
	eventMap := ecJSONCloneMap(ticket.Event)
	eventType := ticket.EventType
	invID := "invocation_" + randomHex(16)
	ec.mu.Unlock()

	// Re-parse config to get runtime object for execution.
	_, rt, perr := ec.ecParseActionConfig(typeID, cfg, secretVals, eventType)
	var result ecActionResult
	if perr != nil {
		now := ecNowUTC()
		result = ecActionResult{
			InvocationID: invID, Status: "failed", SummaryKey: "eventcenter.actions." + typeID + ".failed",
			Output: map[string]any{}, Diagnostics: map[string]any{}, ErrorCode: "action_draft_invalid",
			StartedAt: now, FinishedAt: now,
		}
	} else {
		result = ec.ecExecuteActionRuntime(typeID, rt, secretVals, eventMap, invID)
	}
	resource := ecActionResultResource(result)
	ec.mu.Lock()
	ticket.State = "completed"
	ticket.ErrorCode = result.ErrorCode
	ticket.InvocationID = result.InvocationID
	ticket.Resource = resource
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.action_draft.test", "action_instance", "success", nil)
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{
		"errorCode": result.ErrorCode, "invocationId": result.InvocationID,
		"resource": resource, "ret": 0, "state": "completed",
	})
}

func ecCloneConfigAny(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func (ec *ecManager) handleActionDraftStatus(w http.ResponseWriter, r *http.Request, token string) {
	ec.mu.Lock()
	ticket, ok := ec.draftTickets[token]
	if !ok || ticket == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "action_draft_expired", 1)
		return
	}
	if ticket.State != "completed" && ecNowUTC().After(ticket.Expires) {
		ec.mu.Unlock()
		ecErrorMsg(w, "action_draft_expired", 1)
		return
	}
	resp := map[string]any{"errorCode": ticket.ErrorCode, "invocationId": ticket.InvocationID, "ret": 0, "state": ticket.State}
	if ticket.State == "completed" {
		if resp["errorCode"] == "" {
			resp["errorCode"] = ""
		}
		resp["resource"] = ticket.Resource
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, resp)
}

func ecActionResultResource(r ecActionResult) map[string]any {
	out := map[string]any{
		"invocationId": r.InvocationID,
		"status":       r.Status,
		"summaryKey":   r.SummaryKey,
		"startedAt":    r.StartedAt,
		"finishedAt":   r.FinishedAt,
	}
	if len(r.Output) > 0 {
		out["output"] = r.Output
	}
	if len(r.Diagnostics) > 0 {
		out["diagnostics"] = r.Diagnostics
	}
	return out
}

func (ec *ecManager) ecExecuteActionRuntime(typeID string, rt any, secretVals map[string]string, eventMap map[string]any, invocationID string) ecActionResult {
	ctx := map[string]any{"event": eventMap}
	start := ecNowUTC()
	res := ecActionResult{InvocationID: invocationID, StartedAt: start}
	switch typeID {
	case "http":
		r := rt.(*ecHTTPRuntime)
		urlStr := ecRenderTemplateString(r.URL, ctx)
		method := r.Method
		bodyStr := ecRenderTemplateString(r.Body, ctx)
		if method != "POST" && method != "PUT" && method != "PATCH" {
			bodyStr = ""
		}
		var lastErr error
		var lastStatus int
		var lastBody string
		attempts := r.RetryCount + 1
		for attempt := 0; attempt < attempts; attempt++ {
			reqCtx, cancel := context.WithTimeout(context.Background(), time.Duration(r.TimeoutSeconds)*time.Second)
			req, err := http.NewRequestWithContext(reqCtx, method, urlStr, strings.NewReader(bodyStr))
			if err != nil {
				cancel()
				lastErr = err
				break
			}
			hasCT := false
			for _, h := range r.Headers {
				name := ecRenderTemplateString(h[0], ctx)
				val := ecRenderTemplateString(h[1], ctx)
				req.Header.Set(name, val)
				if strings.EqualFold(name, "content-type") {
					hasCT = true
				}
			}
			if bodyStr != "" && !hasCT {
				ct := ecRenderTemplateString(r.ContentType, ctx)
				if ct == "" {
					ct = "application/json;charset=utf-8"
				}
				req.Header.Set("Content-Type", ct)
			}
			switch r.Authentication {
			case "bearer":
				req.Header.Set("Authorization", "Bearer "+secretVals["bearerToken"])
			case "basic":
				req.SetBasicAuth(secretVals["basicUsername"], secretVals["basicPassword"])
			case "api_key":
				hdr := r.APIKeyHeader
				if hdr == "" {
					hdr = "X-API-Key"
				}
				req.Header.Set(hdr, secretVals["apiKey"])
			}
			tr := &http.Transport{}
			if r.InsecureTLS {
				tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			}
			if r.Network == "tcp4" || r.Network == "tcp6" {
				tr.DialContext = ecDialer(r.Network)
			}
			if r.ProxyType != "" && r.ProxyAddress != "" {
				if pu, err := url.Parse(r.ProxyAddress); err == nil {
					tr.Proxy = http.ProxyURL(pu)
					if (r.ProxyType == "http" || r.ProxyType == "https") && secretVals["proxyUsername"] != "" {
						pu.User = url.UserPassword(secretVals["proxyUsername"], secretVals["proxyPassword"])
					}
				}
			}
			client := &http.Client{Transport: tr}
			resp, err := client.Do(req)
			cancel()
			if err != nil {
				lastErr = err
				if attempt < attempts-1 {
					time.Sleep(time.Duration(r.RetryIntervalMs) * time.Millisecond)
				}
				continue
			}
			rb, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			lastStatus = resp.StatusCode
			lastBody = string(rb)
			lastErr = nil
			if attempt < attempts-1 && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
				time.Sleep(time.Duration(r.RetryIntervalMs) * time.Millisecond)
				continue
			}
			break
		}
		now := ecNowUTC()
		res.FinishedAt = now
		res.DurationMS = now.Sub(start).Milliseconds()
		if lastErr != nil {
			isTimeout := errors.Is(lastErr, context.DeadlineExceeded)
			if ne, ok := lastErr.(net.Error); ok && ne.Timeout() {
				isTimeout = true
			}
			res.Status = "failed"
			res.SummaryKey = "actions.http.failed"
			res.ErrorCode = "executor_failed"
			if isTimeout {
				res.ErrorCode = "action_outcome_unknown"
			}
			res.Diagnostics = map[string]any{}
			res.Output = map[string]any{"statusCode": 0}
			res.OutputSummary = ""
			return res
		}
		status := lastStatus
		res.HTTPStatus = &status
		res.Diagnostics = map[string]any{"http_status": strconv.Itoa(lastStatus)}
		success := lastStatus >= 200 && lastStatus < 300
		if success && !r.DisableContentCheck {
			matched := false
			for _, sc := range r.SuccessContents {
				needle := ecRenderTemplateString(sc, ctx)
				if needle != "" && strings.Contains(lastBody, needle) {
					matched = true
					break
				}
			}
			if !matched {
				success = false
			}
		}
		if success {
			res.Status = "succeeded"
			res.SummaryKey = "actions.http.succeeded"
			res.Output = map[string]any{"response": lastBody}
		} else {
			res.Status = "failed"
			res.SummaryKey = "actions.http.failed"
			res.ErrorCode = "executor_failed"
			res.Output = map[string]any{"statusCode": status, "response": lastBody}
		}
		res.OutputSummary = lastBody
		return res
	case "script":
		r := rt.(*ecScriptRuntime)
		script := ecRenderTemplateString(r.Script, ctx)
		args := make([]string, 0, len(r.Arguments))
		for _, a := range r.Arguments {
			args = append(args, ecRenderTemplateString(a, ctx))
		}
		shArgs := []string{"-c", script, "--"}
		shArgs = append(shArgs, args...)
		execCtx, cancel := context.WithTimeout(context.Background(), time.Duration(r.TimeoutSeconds)*time.Second)
		defer cancel()
		cmd := exec.CommandContext(execCtx, "/bin/sh", shArgs...)
		if r.WorkingDirectory != "" {
			cmd.Dir = ecRenderTemplateString(r.WorkingDirectory, ctx)
		}
		env := os.Environ()
		for _, key := range r.InheritEnvironment {
			if val, ok := os.LookupEnv(key); ok {
				env = append(env, key+"="+val)
			}
		}
		for k, v := range r.Environment {
			env = append(env, k+"="+ecRenderTemplateString(v, ctx))
		}
		cmd.Env = env
		var outBuf bytes.Buffer
		limit := r.MaxOutputBytes
		if limit <= 0 {
			limit = 65536
		}
		w := &ecLimitedBuffer{buf: &outBuf, max: limit}
		cmd.Stdout = w
		cmd.Stderr = w
		err := cmd.Run()
		now := ecNowUTC()
		res.FinishedAt = now
		res.DurationMS = now.Sub(start).Milliseconds()
		exitCode := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				exitCode = ee.ExitCode()
			} else {
				exitCode = 1
			}
		}
		code := exitCode
		res.ExitCode = &code
		res.Diagnostics = map[string]any{"exit_code": strconv.Itoa(exitCode)}
		res.OutputSummary = outBuf.String()
		res.Output = map[string]any{"output": outBuf.String()}
		if err == nil {
			res.Status = "succeeded"
			res.SummaryKey = "actions.script.succeeded"
		} else {
			res.Status = "failed"
			res.SummaryKey = "actions.script.failed"
			res.ErrorCode = "executor_failed"
			if execCtx.Err() == context.DeadlineExceeded {
				res.ErrorCode = "action_outcome_unknown"
			}
		}
		return res
	}
	now := ecNowUTC()
	res.Status = "failed"
	res.SummaryKey = "eventcenter.actions.failed"
	res.ErrorCode = "unsupported_action_type"
	res.Diagnostics = map[string]any{}
	res.StartedAt = start
	res.FinishedAt = now
	return res
}

type ecLimitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (w *ecLimitedBuffer) Write(p []byte) (int, error) {
	remain := w.max - w.buf.Len()
	if remain <= 0 {
		return len(p), nil
	}
	if len(p) > remain {
		w.buf.Write(p[:remain])
	} else {
		w.buf.Write(p)
	}
	return len(p), nil
}

func ecDialer(network string) func(ctx context.Context, networkName, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		if network == "tcp4" || network == "tcp6" {
			return d.DialContext(ctx, network, addr)
		}
		return d.DialContext(ctx, "tcp", addr)
	}
}

// helper kept for tests/tools
func ecSha256HexStr(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

var _ = sha256.Sum256
var _ = hex.EncodeToString
