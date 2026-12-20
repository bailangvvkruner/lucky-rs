package main

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleNatDetectWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 200, map[string]any{"msg": "login invalid", "ret": -1})
		return
	}
	ticket := r.URL.Query().Get("Lucky-Temp-Access-Ticket")
	if ticket == "" || s.tickets == nil || !s.tickets.consume(ticket, "/api/natdetect/ws", http.MethodGet) {
		writeJSON(w, 200, map[string]any{"msg": "login invalid", "ret": -1})
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		writeJSON(w, 200, map[string]any{"msg": "invalid websocket upgrade", "ret": 1})
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writePlain(w, http.StatusInternalServerError, "hijack unsupported")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	accept := wsAccept(key)
	if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"); err != nil {
		return
	}
	_ = rw.Flush()
	writeMsg := func(v any) {
		b, _ := json.Marshal(v)
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_ = wsWriteFrame(rw.Writer, 0x1, b)
	}
	server := r.URL.Query().Get("server")
	if strings.TrimSpace(server) == "" {
		server = "stun.miwifi.com:3478"
	}
	local := ""
	if v4 := g25IPv4List(); len(v4) > 0 {
		local = v4[0]
	} else if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
				local = ipnet.IP.To4().String()
				break
			}
		}
	}
	writeMsg(map[string]any{"log": "开始 NAT 检测，STUN 服务器：" + server})
	writeMsg(map[string]any{
		"server":        server,
		"localAddress":  local,
		"publicAddress": "",
		"otherAddress":  "",
		"display": map[string]any{
			"result":                     "Unknown",
			"mappingBehavior":            "Unknown",
			"filteringBehavior":          "Unknown",
			"addressTranslation":         "Unknown",
			"confidence":                 "low",
			"behaviorDiscoverySupported": false,
		},
		"warnings": []any{"WARN: UDP STUN probe is unavailable in this environment"},
	})
}
