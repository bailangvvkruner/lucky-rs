package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

func ecChannelProfile(ch *mcChannel) string {
	if ch == nil {
		return "markdown"
	}
	mt := ""
	if ch.Config != nil {
		if s, ok := ch.Config["messageType"].(string); ok {
			mt = strings.ToLower(strings.TrimSpace(s))
		}
	}
	switch ch.Type {
	case "dingtalk", "feishu", "wecom", "weixin", "qq":
		if mt == "text" || mt == "markdown" || mt == "html" {
			return mt
		}
		return "markdown"
	case "smtp", "email":
		return "email"
	case "telegram":
		return "text"
	}
	if mt != "" {
		return mt
	}
	return "markdown"
}

// ecRenderPrepared renders an event for a channel. Caller must hold ec.mc.mu.
func (ec *ecManager) ecRenderPrepared(ch *mcChannel, eventType string, payload map[string]any, meta map[string]any, locale, instanceName, recipientKey string) (ecPreparedPreview, error) {
	if ch == nil {
		return ecPreparedPreview{}, errors.New("channel not found")
	}
	if locale == "" {
		locale = ch.MessageLocale
	}
	if locale == "" {
		locale = "zh-CN"
	}
	if instanceName == "" {
		instanceName = "Lucky"
	}
	metaOcc, _ := meta["occurredAt"].(string)
	if metaOcc == "" {
		metaOcc = time.Now().UTC().Format(time.RFC3339Nano)
	}
	metaSev, _ := meta["severity"].(string)
	if metaSev == "" {
		metaSev = "info"
	}
	metaSubj, _ := meta["subjectKey"].(string)
	override := map[string]any{
		"payload":  payload,
		"metadata": meta,
	}
	ctx, _, _ := ec.mc.buildContext(eventType, "", instanceName, locale, "Asia/Shanghai", override)
	// Replace the messagechannels native sample payload with the exact event payload,
	// then apply eventcenter presentation title/summary.
	if spec := ec.ecSpecFor(eventType); spec != nil {
		for _, v := range spec.Variables {
			delete(ctx, v.Name)
		}
	}
	for k, v := range payload {
		ctx[k] = v
	}
	title, summary := ecMessageTitleSummary(ec, eventType, payload, locale)
	ctx["display"] = map[string]any{
		"frontendEntry": "", "severity": metaSev, "source": "", "sourceIPIsIdentity": false,
		"summary": summary, "title": title, "webLoginMethod": "",
	}
	ctx["event"] = map[string]any{
		"class": "", "id": "", "occurredAt": metaOcc, "receivedAt": metaOcc,
		"schemaVersion": 1, "severity": metaSev, "source": "", "subjectKey": metaSubj, "type": eventType,
	}
	ctx["message"] = map[string]any{
		"isTest": true, "kind": "event",
		"source": map[string]any{
			"id": "local", "instanceId": "local", "instanceName": instanceName,
			"isLocal": true, "kind": "local_lucky", "name": "local",
		},
	}
	if r, ok := ctx["render"].(map[string]any); ok {
		r["timeZone"] = "Asia/Shanghai"
		r["locale"] = locale
	}
	profileID := ecChannelProfile(ch)
	rawFields, customTemplate := ec.mc.resolveTemplateForChannel(ch, eventType, profileID, locale)
	var rendered map[string]string
	var err error
	if !customTemplate && profileID == "markdown" && (eventType == "auth.login_failed" || eventType == "auth.login_succeeded") {
		rendered = map[string]string{"title": title, "body": ecAuthMarkdownBody(ec, ctx, eventType, payload, locale, title, summary, instanceName)}
	} else {
		rendered, err = ec.mc.renderTemplateFields(rawFields, ctx)
		if err != nil {
			return ecPreparedPreview{}, err
		}
	}
	if len(rendered) == 0 {
		rendered = map[string]string{"title": eventType, "body": eventType}
	}
	if _, ok := rendered["title"]; !ok {
		if t, ok := rendered["subject"]; ok {
			rendered["title"] = t
		} else if disp, ok := ctx["display"].(map[string]any); ok {
			if t, _ := disp["title"].(string); t != "" {
				rendered["title"] = t
			} else {
				rendered["title"] = eventType
			}
		} else {
			rendered["title"] = eventType
		}
	}
	if _, ok := rendered["body"]; !ok {
		if b, ok := rendered["text"]; ok {
			rendered["body"] = b
		} else if b, ok := rendered["html"]; ok {
			rendered["body"] = b
		} else {
			rendered["body"] = rendered["title"]
		}
	}
	return ecPreparedPreview{
		ChannelID:    ch.ID,
		RecipientKey: recipientKey,
		Format:       profileID,
		ContentType:  "",
		Fields:       rendered,
	}, nil
}

func ecMdEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "*", "&#42;")
	return s
}

func ecAuthMarkdownBody(ec *ecManager, ctx map[string]any, eventType string, payload map[string]any, locale, title, summary, instanceName string) string {
	c := map[string]any{}
	for k, v := range ctx {
		c[k] = v
	}
	c["display"] = map[string]any{"title": title, "summary": summary}
	c["message"] = map[string]any{"source": map[string]any{"instanceName": instanceName}}
	account := ecString(payload["account"])
	reason := ecString(payload["reason"])
	method := ecString(payload["authMethod"])
	if method == "" {
		method = "password"
	}
	mpEn, mpZh, mpTw := ecAuthMethodLabels(method)
	methodLabel := mpEn
	if locale == "zh-CN" {
		methodLabel = mpZh
	} else if locale == "zh-TW" {
		methodLabel = mpTw
	}
	c["accountBody"] = account
	if eventType == "auth.login_succeeded" {
		c["accountBody"] = ""
	}
	c["authMethodLabel"] = methodLabel
	if ecString(payload["authProvider"]) != "" {
		pEn, pZh, pTw := "", "", ""
		_ = pEn
		dispZh, _ := ecAuthProviderDisplay(payload, "zh-CN")
		dispTw, _ := ecAuthProviderDisplay(payload, "zh-TW")
		dispEn, _ := ecAuthProviderDisplay(payload, "en-US")
		_ = dispZh
		_ = dispTw
		_ = dispEn
		_ = pEn
		_ = pZh
		_ = pTw
		disp, _ := ecAuthProviderDisplay(payload, locale)
		switch strings.ToLower(ecString(payload["authProvider"])) {
		case "github":
			disp = "GitHub"
		case "google":
			disp = "Google"
		case "oidc":
			disp = "OIDC"
		case "wechat", "weixin":
			disp = "WeChat"
		case "qq":
			disp = "QQ"
		default:
			disp = ecString(payload["authProvider"])
		}
		c["authProviderLabel"] = disp
	} else {
		c["authProviderLabel"] = ""
	}
	if v, ok := payload["authProviderName"].(string); ok {
		c["authProviderName"] = v
	} else {
		c["authProviderName"] = ""
	}
	if v, ok := payload["mfaRequired"].(bool); ok {
		c["hasMfaRequired"] = true
		c["mfaRequiredLabel"] = ecBoolLabel(v, locale)
	} else {
		c["hasMfaRequired"] = false
		c["mfaRequiredLabel"] = ""
	}
	if v, ok := payload["mfaProvided"].(bool); ok {
		c["hasMfaProvided"] = true
		c["mfaProvidedLabel"] = ecBoolLabel(v, locale)
	} else {
		c["hasMfaProvided"] = false
		c["mfaProvidedLabel"] = ""
	}
	reasonLine := ""
	if reason != "" && !(eventType == "auth.login_succeeded" && reason == "success") {
		switch locale {
		case "en-US":
			reasonLine = "Reason"
		case "zh-TW":
			reasonLine = "失敗原因"
		default:
			reasonLine = "失败原因"
		}
		reasonLine = ecReasonLabel(reason, locale)
	}
	c["reasonLine"] = reasonLine
	accountLine := ""
	if eventType == "auth.login_failed" && account != "" {
		esc := ecMdEscape(account)
		switch locale {
		case "en-US":
			accountLine = "**Account:** " + esc
		case "zh-TW":
			accountLine = "**帳號:** " + esc
		default:
			accountLine = "**账号:** " + esc
		}
	}
	c["accountLine"] = accountLine
	sourceIP := ecString(payload["sourceIP"])
	location := ecString(payload["sourceIPLocation"])
	sourceLine := ""
	if sourceIP != "" {
		ipLabel := "Source IP"
		if locale == "zh-CN" {
			ipLabel = "来源 IP"
		} else if locale == "zh-TW" {
			ipLabel = "來源 IP"
		}
		sourceLine = "**" + ipLabel + ":** " + ecMdEscape(sourceIP)
		if location != "" {
			sourceLine += " (" + ecMdEscape(location) + ")"
		}
	}
	c["sourceLine"] = sourceLine
	// Build plain markdown lines matching eventcenter presentation order.
	var b strings.Builder
	b.WriteString("## " + ecMdEscape(title) + "\n\n")
	instLabel := "Lucky 实例："
	if locale == "en-US" {
		instLabel = "Lucky instance:"
	}
	b.WriteString("**" + instLabel + "** " + ecMdEscape(instanceName) + "\n\n")
	b.WriteString("> " + ecMdEscape(summary) + "\n\n")
	if accountLine != "" {
		b.WriteString(accountLine + "\n\n")
	}
	if sourceLine != "" {
		b.WriteString(sourceLine + "\n\n")
	}
	if methodLabel != "" {
		authLabel := "Authentication"
		if locale == "zh-CN" {
			authLabel = "认证方式"
		} else if locale == "zh-TW" {
			authLabel = "驗證方式"
		}
		b.WriteString("**" + authLabel + ":** " + ecMdEscape(methodLabel) + "\n\n")
	}
	if pv, _ := c["authProviderLabel"].(string); pv != "" {
		provLabel := "Sign-in provider"
		if locale == "zh-CN" {
			provLabel = "第三方登录提供方"
		} else if locale == "zh-TW" {
			provLabel = "第三方登入提供方"
		}
		b.WriteString("**" + provLabel + ":** " + ecMdEscape(pv) + "\n\n")
	}
	if pn, _ := c["authProviderName"].(string); pn != "" {
		nameLabel := "Provider display name"
		if locale == "zh-CN" {
			nameLabel = "提供方显示名"
		} else if locale == "zh-TW" {
			nameLabel = "提供方顯示名稱"
		}
		b.WriteString("**" + nameLabel + ":** " + ecMdEscape(pn) + "\n\n")
	}
	if has, _ := c["hasMfaRequired"].(bool); has {
		lbl := ecDetailLabel("mfaRequired", locale)
		b.WriteString("**" + lbl + ":** " + ecMdEscape(c["mfaRequiredLabel"].(string)) + "\n\n")
	}
	if has, _ := c["hasMfaProvided"].(bool); has {
		lbl := ecDetailLabel("mfaProvided", locale)
		b.WriteString("**" + lbl + ":** " + ecMdEscape(c["mfaProvidedLabel"].(string)) + "\n\n")
	}
	if ua := ecString(payload["userAgent"]); ua != "" {
		uaLabel := "客户端"
		if locale == "en-US" {
			uaLabel = "Client"
		} else if locale == "zh-TW" {
			uaLabel = "用戶端"
		}
		b.WriteString("**" + uaLabel + ":** " + ecMdEscape(ua) + "\n\n")
	}
	if reasonLine != "" {
		rl := "Reason"
		if locale == "zh-CN" {
			rl = "失败原因"
		} else if locale == "zh-TW" {
			rl = "失敗原因"
		}
		b.WriteString("**" + rl + ":** " + ecMdEscape(reasonLine) + "\n\n")
	}
	if metaOcc, _ := payload["__occurredAt"].(string); metaOcc != "" {
		_ = metaOcc
	}
	if evMap, ok := c["event"].(map[string]any); ok {
		if occ, _ := evMap["occurredAt"].(string); occ != "" {
			if t, err := time.Parse(time.RFC3339Nano, occ); err == nil {
				tl := t.In(ecCST).Format("2006-01-02 15:04:05")
				timeLabel := "发生时间："
				if locale == "en-US" {
					timeLabel = "Occurred at: "
				} else if locale == "zh-TW" {
					timeLabel = "發生時間："
				}
				b.WriteString("**" + timeLabel + "** " + tl + "\n\n")
			}
		}
	}
	return b.String()
}

func (ec *ecManager) ecDeliverPrepared(chID, eventType string, preview ecPreparedPreview, source string, isTest bool) mcDispatchResult {
	if ec.mc == nil {
		return mcDispatchResult{Success: false, ErrorKind: "configuration_error", Message: "message channels unavailable"}
	}
	ec.mc.mu.Lock()
	defer ec.mc.mu.Unlock()
	ch := ec.mc.channelByID(chID)
	if ch == nil {
		return mcDispatchResult{Success: false, ErrorKind: "not_found", Message: "channel not found"}
	}
	req := mcDispatchReq{
		Title:     preview.Fields["title"],
		Body:      preview.Fields["body"],
		ProfileID: preview.Format,
		Rendered:  preview.Fields,
		EventType: eventType,
		Source:    source,
		IsTest:    isTest,
	}
	res := ec.mc.dispatchChannel(ch, req)
	ec.mc.recordDeliveryLocked(ch, source, req, res)
	ec.mc.saveLocked()
	return res
}

func (ec *ecManager) ecPrepareDestination(channelID, eventType string, payload, meta map[string]any, locale, recipientKey string) (ecPreparedPreview, error) {
	if ec.mc == nil {
		return ecPreparedPreview{}, errors.New("message channels unavailable")
	}
	ec.mc.mu.Lock()
	defer ec.mc.mu.Unlock()
	ch := ec.mc.channelByID(channelID)
	if ch == nil {
		return ecPreparedPreview{}, errors.New("channel not found")
	}
	ec.mu.Lock()
	instanceName := ec.state.InstanceName
	ec.mu.Unlock()
	return ec.ecRenderPrepared(ch, eventType, payload, meta, locale, instanceName, recipientKey)
}

func (ec *ecManager) ecPrepareWithChannel(ch *mcChannel, eventType string, payload, meta map[string]any, locale, recipientKey string) (ecPreparedPreview, *mcChannel, error) {
	if ch == nil {
		return ecPreparedPreview{}, nil, errors.New("channel not found")
	}
	ec.mu.Lock()
	instanceName := ec.state.InstanceName
	ec.mu.Unlock()
	p, err := ec.ecRenderPrepared(ch, eventType, payload, meta, locale, instanceName, recipientKey)
	return p, ch, err
}

func ecMessageTitleSummary(ec *ecManager, eventType string, payload map[string]any, locale string) (string, string) {
	ev := ecEvent{Type: eventType, Payload: payload}
	ec.ecBuildPresentation(&ev)
	title := ev.Titles[locale]
	if title == "" {
		title = ev.Titles["zh-CN"]
	}
	if title == "" {
		title = eventType
	}
	summary := ev.Summaries[locale]
	if summary == "" {
		summary = ev.Summaries["zh-CN"]
	}
	if summary == "" {
		summary = title
	}
	return title, summary
}

func ecEventMeta(ev *ecEvent) map[string]any {
	if ev == nil {
		return nil
	}
	return map[string]any{
		"occurredAt": ev.OccurredAt.Format(time.RFC3339Nano),
		"severity":   ev.Severity,
		"subjectKey": ev.SubjectKey,
	}
}

func ecHTTPStatusOf(res mcDispatchResult) int {
	if res.Receipt != nil {
		if n, ok := res.Receipt["statusCode"]; ok {
			if i, ok := ecNumberToInt64(n); ok {
				return int(i)
			}
		}
	}
	if res.Success {
		return 200
	}
	return 0
}

func ecJSONField(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return v
}

var _ = http.StatusOK
