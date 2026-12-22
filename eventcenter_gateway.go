package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (ec *ecManager) handleModuleActionTargets(w http.ResponseWriter, r *http.Request) {
	if len(ec.moduleTargetsRaw) > 0 {
		var raw map[string]any
		if json.Unmarshal(ec.moduleTargetsRaw, &raw) == nil {
			raw["ret"] = 0
			ecWriteJSON(w, 200, raw)
			return
		}
	}
	out := map[string]any{
		"availableModules":   []string{"ddns", "portforward", "stun", "webservice", "cron", "wol"},
		"groups":             []map[string]any{},
		"list":               []any{},
		"ret":                0,
		"unavailableModules": []string{},
	}
	ecWriteJSON(w, 200, out)
}

func (ec *ecManager) ecGatewayConnDTO(c ecGatewayConn) map[string]any {
	out := map[string]any{
		"id": c.ID, "name": c.Name, "enabled": c.Enabled, "url": c.URL,
		"username": c.Username, "passwordSet": c.Password != "", "version": c.Version,
	}
	if c.SenderName != "" {
		out["senderName"] = c.SenderName
	}
	if c.ReceiverID != "" {
		out["receiverId"] = c.ReceiverID
	}
	return out
}

func (ec *ecManager) ecFindGatewayLocked(id string) *ecGatewayConn {
	for i := range ec.state.GatewayConnections {
		if ec.state.GatewayConnections[i].ID == id {
			return &ec.state.GatewayConnections[i]
		}
	}
	return nil
}

func (ec *ecManager) handleGatewayConnectionsList(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	list := make([]map[string]any, 0, len(ec.state.GatewayConnections))
	for _, c := range ec.state.GatewayConnections {
		list = append(list, ec.ecGatewayConnDTO(c))
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"list": list, "ret": 0})
}

func (ec *ecManager) ecGatewayCapabilities(baseURL, username, password, senderName string, withSenderName bool) (map[string]any, error) {
	if ec == nil {
		return nil, errors.New("unavailable")
	}
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("invalid url")
	}
	target := ecJoinURL(baseURL, "/v1/push/capabilities")
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(username, password)
	req.Header.Set("Content-Type", "application/json")
	ec.mu.Lock()
	sourceID := ec.state.ReceiverSourceID
	ec.mu.Unlock()
	if withSenderName {
		req.Header.Set("lucky-push-name", senderName)
	} else {
		req.Header.Set("lucky-push-name", "")
	}
	req.Header.Set("lucky-push-source", sourceID)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("gateway probe failed")
	}
	var caps map[string]any
	if err := json.Unmarshal(body, &caps); err != nil || caps == nil {
		return nil, errors.New("invalid gateway capabilities")
	}
	if ecString(caps["routeId"]) == "" && ecString(caps["instanceId"]) == "" {
		return nil, errors.New("invalid gateway capabilities")
	}
	return caps, nil
}

func (ec *ecManager) ecGatewayMutationFromBody(body map[string]any, existing *ecGatewayConn) (ecGatewayConn, error) {
	name := strings.TrimSpace(ecString(body["name"]))
	senderName := strings.TrimSpace(ecString(body["senderName"]))
	rawURL := strings.TrimSpace(ecString(body["url"]))
	username := strings.TrimSpace(ecString(body["username"]))
	password := ecString(body["password"])
	enabled, _ := body["enabled"].(bool)
	if name == "" || senderName == "" || rawURL == "" || username == "" {
		return ecGatewayConn{}, errors.New("invalid connection")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ecGatewayConn{}, errors.New("invalid url")
	}
	if existing != nil && password == "" {
		password = existing.Password
	}
	if password == "" {
		return ecGatewayConn{}, errors.New("password required")
	}
	conn := ecGatewayConn{
		Name: name, SenderName: senderName, Enabled: enabled, URL: rawURL,
		Username: username, Password: password,
	}
	return conn, nil
}

func (ec *ecManager) handleGatewayConnectionSave(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "gateway_connection_invalid", 2)
		return
	}
	ec.mu.Lock()
	var existing *ecGatewayConn
	if id != "" {
		existing = ec.ecFindGatewayLocked(id)
		if existing == nil {
			ec.mu.Unlock()
			ecErrorMsg(w, "gateway_connection_failed", 2)
			return
		}
		ev, ok := ecMapNumberInt64(body, "expectedVersion")
		if !ok || uint64(ev) != existing.Version {
			ec.mu.Unlock()
			ecErrorMsg(w, "gateway_connection_failed", 2)
			return
		}
	}
	conn, err := ec.ecGatewayMutationFromBody(body, existing)
	if err != nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "gateway_connection_invalid", 2)
		return
	}
	receiverSource := ec.state.ReceiverSourceID
	ec.mu.Unlock()
	caps, err := ec.ecGatewayCapabilities(conn.URL, conn.Username, conn.Password, conn.SenderName, false)
	if err != nil {
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	now := ecNowUTC()
	ec.mu.Lock()
	defer ec.mu.Unlock()
	if id == "" {
		conn.ID = "gateway_" + randomHex(8)
		conn.Version = 1
		conn.CreatedAt = now
		conn.UpdatedAt = now
		conn.ReceiverID = ecString(caps["instanceId"])
		if conn.ReceiverID == "" {
			conn.ReceiverID = ecString(caps["routeId"])
		}
		conn.Capabilities = caps
		ec.state.GatewayConnections = append(ec.state.GatewayConnections, conn)
	} else {
		idx := -1
		for i := range ec.state.GatewayConnections {
			if ec.state.GatewayConnections[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			ecErrorMsg(w, "gateway_connection_failed", 2)
			return
		}
		conn.ID = id
		conn.Version = ec.state.GatewayConnections[idx].Version + 1
		conn.CreatedAt = ec.state.GatewayConnections[idx].CreatedAt
		conn.UpdatedAt = now
		conn.ReceiverID = ecString(caps["instanceId"])
		if conn.ReceiverID == "" {
			conn.ReceiverID = ecString(caps["routeId"])
		}
		conn.Capabilities = caps
		ec.state.GatewayConnections[idx] = conn
	}
	_ = receiverSource
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.gateway_connection.save", "gateway_connection", "success", map[string]any{"id": conn.ID})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"connection": ec.ecGatewayConnDTO(conn), "ret": 0})
}

func (ec *ecManager) handleGatewayConnectionDelete(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	ev, err := strconv.ParseUint(r.URL.Query().Get("expectedVersion"), 10, 64)
	if err != nil {
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	idx := -1
	for i := range ec.state.GatewayConnections {
		if ec.state.GatewayConnections[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 || ec.state.GatewayConnections[idx].Version != ev {
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	ec.state.GatewayConnections = append(ec.state.GatewayConnections[:idx], ec.state.GatewayConnections[idx+1:]...)
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.gateway_connection.delete", "gateway_connection", "success", map[string]any{"id": id})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"ret": 0})
}

func (ec *ecManager) handleGatewayProbe(w http.ResponseWriter, r *http.Request) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "gateway_connection_invalid", 2)
		return
	}
	id := r.URL.Query().Get("id")
	ec.mu.Lock()
	var existing *ecGatewayConn
	if id != "" {
		existing = ec.ecFindGatewayLocked(id)
		if existing == nil {
			ec.mu.Unlock()
			ecErrorMsg(w, "gateway_connection_failed", 2)
			return
		}
		ev, ok := ecMapNumberInt64(body, "expectedVersion")
		if !ok || uint64(ev) != existing.Version {
			ec.mu.Unlock()
			ecErrorMsg(w, "gateway_connection_invalid", 2)
			return
		}
	}
	conn, err := ec.ecGatewayMutationFromBody(body, existing)
	ec.mu.Unlock()
	if err != nil {
		ecErrorMsg(w, "gateway_connection_invalid", 2)
		return
	}
	caps, err := ec.ecGatewayCapabilities(conn.URL, conn.Username, conn.Password, conn.SenderName, true)
	if err != nil {
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	channels, err := ec.ecGatewayRemoteGetAny(conn, "/v1/push/channels", true)
	if err != nil {
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	ecWriteJSON(w, 200, map[string]any{"capabilities": caps, "result": channels, "ret": 0})
}

func (ec *ecManager) ecGatewayRemoteGetAny(conn ecGatewayConn, suffix string, withSenderName bool) (any, error) {
	target := ecJoinURL(conn.URL, suffix)
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(conn.Username, conn.Password)
	req.Header.Set("Content-Type", "application/json")
	if withSenderName {
		req.Header.Set("lucky-push-name", conn.SenderName)
	} else {
		req.Header.Set("lucky-push-name", "")
	}
	ec.mu.Lock()
	sourceID := ec.state.ReceiverSourceID
	ec.mu.Unlock()
	req.Header.Set("lucky-push-source", sourceID)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("gateway request failed")
	}
	var out any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (ec *ecManager) ecGatewayWithCapsAndGet(conn ecGatewayConn, suffix string, withSenderName bool) (any, error) {
	if _, err := ec.ecGatewayCapabilities(conn.URL, conn.Username, conn.Password, conn.SenderName, false); err != nil {
		return nil, err
	}
	return ec.ecGatewayRemoteGetAny(conn, suffix, withSenderName)
}

func (ec *ecManager) handleGatewayDirectory(w http.ResponseWriter, r *http.Request, id, kind string) {
	ec.mu.Lock()
	conn := ec.ecFindGatewayLocked(id)
	if conn == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	connCopy := *conn
	ec.mu.Unlock()
	var suffix string
	switch kind {
	case "channels":
		suffix = "/v1/push/channels"
	case "formats":
		ch := strings.TrimSpace(r.URL.Query().Get("channelId"))
		if ch == "" {
			ecErrorMsg(w, "invalid_request", 1)
			return
		}
		suffix = "/v1/push/channels/" + url.PathEscape(ch) + "/formats"
	default:
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	out, err := ec.ecGatewayWithCapsAndGet(connCopy, suffix, false)
	if err != nil {
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	ecWriteJSON(w, 200, map[string]any{"result": out, "ret": 0})
}

func (ec *ecManager) handleGatewayReceipt(w http.ResponseWriter, r *http.Request, id, receipt string) {
	q := r.URL.Query()
	queueEpoch := strings.TrimSpace(q.Get("queueEpoch"))
	routeID := strings.TrimSpace(q.Get("routeId"))
	if queueEpoch == "" || routeID == "" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	conn := ec.ecFindGatewayLocked(id)
	if conn == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	connCopy := *conn
	ec.mu.Unlock()
	suffix := "/v1/push/receipts/" + url.PathEscape(receipt) + "?queueEpoch=" + url.QueryEscape(queueEpoch) + "&routeId=" + url.QueryEscape(routeID)
	out, err := ec.ecGatewayWithCapsAndGet(connCopy, suffix, false)
	if err != nil {
		ecErrorMsg(w, "gateway_connection_failed", 2)
		return
	}
	ecWriteJSON(w, 200, map[string]any{"result": out, "ret": 0})
}

func (ec *ecManager) handleGatewayTest(w http.ResponseWriter, r *http.Request) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	eventType := ecString(body["eventType"])
	if ec.ecSpecFor(eventType) == nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	step, ok := body["step"].(map[string]any)
	if !ok || step == nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	// step may be wrapped {kind:"gatewayPush", gatewayPush:{...}} or direct gateway push config
	gp := step
	if inner, ok := step["gatewayPush"].(map[string]any); ok {
		gp = inner
	}
	if ecString(gp["peerId"]) == "" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	dests, ok := gp["destinations"].([]any)
	if !ok || len(dests) == 0 {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ecWriteJSON(w, 200, map[string]any{"queueEpoch": "", "result": map[string]any{"outcomes": []any{}}, "routeId": "", "ret": 0})
}

var _ = base64.StdEncoding
