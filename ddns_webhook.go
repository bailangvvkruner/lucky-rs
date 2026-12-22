package main

import (
	"context"
	"crypto/rand"
	cryptotls "crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func ddnsCryptoRandRead(b []byte) (int, error) {
	return rand.Read(b)
}

func ddnsInsecureTLSConfig() *cryptotls.Config {
	return &cryptotls.Config{InsecureSkipVerify: true}
}

func ddnsDomainOfRecord(rec *ddnsSyncRecord) string {
	if rec == nil {
		return ""
	}
	sub := strings.TrimSpace(rec.subDomain())
	dom := strings.TrimSpace(rec.baseDomain())
	if dom == "" {
		dom = strings.TrimSpace(rec.dataString("fullDomainName"))
	}
	if sub == "" || sub == "@" {
		return dom
	}
	return sub + "." + dom
}

func ddnsDomainLists(t *ddnsTask) (success, failed []string) {
	for _, rec := range t.Records {
		if rec == nil || rec.Disable {
			continue
		}
		dom := ddnsDomainOfRecord(rec)
		if dom == "" {
			continue
		}
		failedStatus := false
		if rec.meta != nil && rec.meta.updateStatus == "SYNC_FAILURE" {
			failedStatus = true
		}
		if failedStatus {
			failed = append(failed, dom)
		} else {
			success = append(success, dom)
		}
	}
	return success, failed
}

func ddnsWebhookVarsFromInfo(t *ddnsTask, info *ddnsInfo) map[string]string {
	vars := map[string]string{
		"ipAddr": "", "ipv4Addr": "", "ipv6Addr": "",
		"successDomains": "", "failedDomains": "",
		"successDomainsLine": "", "failedDomainsLine": "",
		"time": ddnsNowDash(),
	}
	if info != nil {
		if info.ipv4Addr != "" {
			vars["ipv4Addr"] = info.ipv4Addr
		}
		if info.ipv6Addr != "" {
			vars["ipv6Addr"] = info.ipv6Addr
		}
	}
	if t.V1TaskType == "IPv4" {
		vars["ipAddr"] = vars["ipv4Addr"]
	} else {
		vars["ipAddr"] = vars["ipv6Addr"]
	}
	s, f := ddnsDomainLists(t)
	vars["successDomains"] = strings.Join(s, ",")
	vars["failedDomains"] = strings.Join(f, ",")
	vars["successDomainsLine"] = strings.Join(s, `\n`)
	vars["failedDomainsLine"] = strings.Join(f, `\n`)
	return vars
}

func ddnsWebhookTestVars() map[string]string {
	s := []string{"www1.google.com", "www2.google.com", "www3.google.com", "www4.google.com"}
	f := []string{"www1.github.com", "www2.github.com", "www3.github.com", "www4.github.com"}
	return map[string]string{
		"ipAddr": "66.66.66.66", "ipv4Addr": "66.66.66.66", "ipv6Addr": "::6",
		"successDomains": strings.Join(s, ","), "failedDomains": strings.Join(f, ","),
		"successDomainsLine": strings.Join(s, `\n`), "failedDomainsLine": strings.Join(f, `\n`),
		"time": ddnsNowDash(),
	}
}

type ddnsWebhookResult struct {
	Response string
	ErrMsg   string
}

func ddnsWebhookSuccessPolicy(disable bool, successContent []string, statusCode int, body string, vars map[string]string) string {
	if statusCode < 200 || statusCode >= 300 {
		return fmt.Sprintf("NetworkCallApiFailure :\n statusCode:%d\n%s", statusCode, body)
	}
	if disable {
		return ""
	}
	for _, pat := range successContent {
		want := ddnsReplaceCallbackString(pat, vars)
		if strings.Contains(body, want) {
			return ""
		}
	}
	return fmt.Sprintf("NetworkCallApiFailure :\n statusCode:%d\n%s", statusCode, body)
}

func ddnsWebhookDo(ctx context.Context, wc *ddnsWebhookClient, vars map[string]string) ddnsWebhookResult {
	if wc == nil {
		return ddnsWebhookResult{ErrMsg: "webhook client is nil"}
	}
	methodOrig := strings.TrimSpace(wc.WebhookMethod)
	method := strings.ToUpper(methodOrig)
	switch method {
	case "GET", "POST", "PUT", "DELETE":
	default:
		return ddnsWebhookResult{ErrMsg: "UnsupportMethod " + wc.WebhookMethod}
	}
	rawURL := ddnsReplaceCallbackString(wc.WebhookURL, vars)
	u, err := url.Parse(rawURL)
	if err != nil {
		return ddnsWebhookResult{ErrMsg: fmt.Sprintf("url format parse error:%v", err)}
	}
	if u.Host != "" || u.Scheme != "" {
		q := u.Query()
		u.RawQuery = q.Encode()
		rawURL = u.String()
	}
	headers, basicUser, basicPass, err := ddnsRenderHeaderLines(wc.WebhookHeaders, vars, true)
	if err != nil {
		return ddnsWebhookResult{ErrMsg: err.Error()}
	}
	bodyStr := ddnsReplaceCallbackString(wc.WebhookRequestBody, vars)
	attempts := 1
	if wc.RetryCount > 0 {
		attempts += wc.RetryCount
	}
	retryInterval := wc.RetryInterval
	if retryInterval <= 0 {
		retryInterval = 500
	}
	timeout := wc.WebHookTimeout
	if timeout <= 0 {
		timeout = 15
	}
	if timeout > 600 {
		timeout = 600
	}
	var last ddnsWebhookResult
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return last
			case <-time.After(time.Duration(retryInterval) * time.Millisecond):
			}
		}
		last = ddnsWebhookDoOnce(ctx, wc, method, rawURL, bodyStr, headers, basicUser, basicPass, timeout, vars)
		if last.ErrMsg == "" {
			return last
		}
	}
	return last
}

func ddnsWebhookDoOnce(ctx context.Context, wc *ddnsWebhookClient, method, rawURL, bodyStr string, headers map[string]string, basicUser, basicPass string, timeout int, vars map[string]string) ddnsWebhookResult {
	reqCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
		defer cancel()
	}
	var body io.Reader
	if method == "POST" || method == "PUT" {
		if bodyStr != "" {
			body = strings.NewReader(bodyStr)
		} else {
			body = http.NoBody
		}
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, body)
	if err != nil {
		return ddnsWebhookResult{ErrMsg: "NetworkCallApiFailure " + err.Error()}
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
	if method == "POST" || method == "PUT" {
		if contentType == "" {
			contentType = "application/json;charset=utf-8"
		}
		req.Header.Set("Content-Type", contentType)
	} else if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if basicUser != "" || basicPass != "" {
		raw := basicUser + ":" + basicPass
		req.Header.Set("Authorization", "Basic "+ddnsBasicAuth(raw))
	}
	dialer := &net.Dialer{Timeout: time.Duration(timeout) * time.Second}
	if wc.WebhookLocalAddr != "" {
		addr := strings.TrimSpace(wc.WebhookLocalAddr)
		if host, port, err := net.SplitHostPort(addr); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				if p, err := strconv.Atoi(port); err == nil {
					dialer.LocalAddr = &net.TCPAddr{IP: ip, Port: p}
				}
			}
		} else if ip := net.ParseIP(addr); ip != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	network := strings.TrimSpace(wc.WebhookNetworkType)
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		network = ""
	}
	tr := &http.Transport{
		TLSHandshakeTimeout: time.Duration(timeout) * time.Second,
		DisableKeepAlives:   true,
	}
	if network != "" {
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		}
	} else {
		tr.DialContext = dialer.DialContext
	}
	if wc.WebhookProxyAddr != "" {
		scheme := wc.WebhookProxy
		if scheme == "" {
			scheme = "http"
		}
		pu := &url.URL{Scheme: scheme, Host: wc.WebhookProxyAddr}
		if wc.WebhookProxyUser != "" || wc.WebhookProxyPassword != "" {
			pu.User = url.UserPassword(wc.WebhookProxyUser, wc.WebhookProxyPassword)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	client := ddnsBuildHTTPClient(tr, time.Duration(timeout)*time.Second, wc.WebhookInsecureSkipVerify)
	resp, err := client.Do(req)
	if err != nil {
		return ddnsWebhookResult{ErrMsg: "NetworkCallApiFailure " + err.Error()}
	}
	defer resp.Body.Close()
	var reader io.Reader = resp.Body
	if wc.WebhookResponseLimitBytes > 0 {
		reader = io.LimitReader(resp.Body, int64(wc.WebhookResponseLimitBytes))
	} else {
		reader = io.LimitReader(resp.Body, 2<<20)
	}
	respBytes, err := io.ReadAll(reader)
	if err != nil {
		return ddnsWebhookResult{ErrMsg: "NetworkCallApiFailure " + err.Error()}
	}
	respBody := string(respBytes)
	errMsg := ddnsWebhookSuccessPolicy(wc.WebhookDisableCallbackSuccessContentCheck, wc.WebhookSuccessContent, resp.StatusCode, respBody, vars)
	return ddnsWebhookResult{Response: respBody, ErrMsg: errMsg}
}

func ddnsBasicAuth(raw string) string {
	return base64.StdEncoding.EncodeToString([]byte(raw))
}

func ddnsRecordWebhookResult(info *ddnsInfo, wc *ddnsWebhookClient, res ddnsWebhookResult, global bool) {
	now := ddnsNowDash()
	info.mu.Lock()
	defer info.mu.Unlock()
	if !global {
		info.webhookCallTime = now
		info.webhookCallResult = res.ErrMsg == ""
		info.webhookErr = res.ErrMsg
		hist := ddnsWebhookHistory{CallTime: now, CallResult: "success"}
		if res.ErrMsg != "" {
			hist.CallResult = "failure"
		}
		info.webhookHistory = capSlice(append(info.webhookHistory, hist), 10)
	} else {
		info.globalCallTime = now
		info.globalCallResult = res.ErrMsg == ""
		info.globalErr = res.ErrMsg
		hist := ddnsWebhookHistory{CallTime: now, CallResult: "success"}
		if res.ErrMsg != "" {
			hist.CallResult = "failure"
		}
		info.globalHistory = capSlice(append(info.globalHistory, hist), 10)
	}
}

func (m *ddnsManager) execTaskWebhook(t *ddnsTask, info *ddnsInfo, _ map[string]string) {
	wc := t.ddnsWebhookClient
	vars := ddnsWebhookVarsFromInfo(t, info)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res := ddnsWebhookDo(ctx, &wc, vars)
	ddnsRecordWebhookResult(info, &wc, res, false)
	m.addLog(fmt.Sprintf("DDNS任务[%s] Webhook调用结果: %v", t.TaskName, res.ErrMsg == ""), "info")
}

func (m *ddnsManager) execGlobalWebhook(t *ddnsTask, info *ddnsInfo, _ map[string]string) {
	if !m.cfg.WebhookEnable {
		return
	}
	wc := m.cfg.ddnsWebhookClient
	vars := ddnsWebhookVarsFromInfo(t, info)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res := ddnsWebhookDo(ctx, &wc, vars)
	ddnsRecordWebhookResult(info, &wc, res, true)
}
