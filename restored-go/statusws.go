package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- temporary access tickets (official: POST /api/temp-access-tickets) ----

type accessTicket struct {
	Path    string
	Method  string
	Expires time.Time
}

type ticketStore struct {
	mu sync.Mutex
	m  map[string]*accessTicket
}

func newTicketStore() *ticketStore { return &ticketStore{m: map[string]*accessTicket{}} }

func (ts *ticketStore) issue(path, method string, ttl time.Duration) (string, int) {
	if ttl <= 0 {
		ttl = 300 * time.Second
	}
	if ttl > 3600*time.Second {
		ttl = 3600 * time.Second
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	ticket := base64.RawURLEncoding.EncodeToString(raw)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	// prune expired
	now := time.Now()
	for k, v := range ts.m {
		if now.After(v.Expires) {
			delete(ts.m, k)
		}
	}
	ts.m[ticket] = &accessTicket{Path: path, Method: strings.ToUpper(method), Expires: now.Add(ttl)}
	return ticket, int(ttl / time.Second)
}

func (ts *ticketStore) consume(ticket, path, method string) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t, ok := ts.m[ticket]
	if !ok {
		return false
	}
	delete(ts.m, ticket)
	if time.Now().After(t.Expires) {
		return false
	}
	if t.Method != strings.ToUpper(method) {
		return false
	}
	want := t.Path
	if i := strings.IndexByte(want, '?'); i >= 0 {
		want = want[:i]
	}
	if want != path {
		return false
	}
	return true
}

func (s *Server) handleTempAccessTicket(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "无效的请求", "ret": 1})
		return
	}
	path := stringField(body, "path")
	method := stringField(body, "method")
	if method == "" {
		method = http.MethodGet
	}
	if path == "" || !strings.HasPrefix(path, "/") {
		writeJSON(w, 200, map[string]any{"msg": "无效的临时访问路径", "ret": 1})
		return
	}
	ttl := 300
	if v, ok := body["ttlSeconds"].(float64); ok && v > 0 {
		ttl = int(v)
	}
	ticket, expiresIn := s.tickets.issue(path, method, time.Duration(ttl)*time.Second)
	writeJSON(w, 200, map[string]any{
		"expiresIn":   expiresIn,
		"ret":         0,
		"ticket":      ticket,
		"ticketParam": "Lucky-Temp-Access-Ticket",
	})
}

// ---- minimal RFC6455 server helpers for /api/status/ws ----

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func wsWriteFrame(w *bufio.Writer, opcode byte, payload []byte) error {
	if _, err := w.Write([]byte{0x80 | opcode}); err != nil {
		return err
	}
	n := len(payload)
	switch {
	case n < 126:
		if err := w.WriteByte(byte(n)); err != nil {
			return err
		}
	case n <= 0xffff:
		var b [3]byte
		b[0] = 126
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		if _, err := w.Write(b[:]); err != nil {
			return err
		}
	default:
		var b [9]byte
		b[0] = 127
		binary.BigEndian.PutUint64(b[1:], uint64(n))
		if _, err := w.Write(b[:]); err != nil {
			return err
		}
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	return w.Flush()
}

// ---- protobuf wire encoding for official StatusFrame ----

func pbVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func pbTag(dst []byte, field int, wire int) []byte {
	return pbVarint(dst, uint64(field<<3|wire))
}

func pbUint(dst []byte, field int, v uint64) []byte {
	dst = pbTag(dst, field, 0)
	return pbVarint(dst, v)
}

func pbFloat(dst []byte, field int, v float32) []byte {
	dst = pbTag(dst, field, 5)
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], math.Float32bits(v))
	return append(dst, b[:]...)
}

func pbString(dst []byte, field int, v string) []byte {
	if v == "" {
		return dst
	}
	dst = pbTag(dst, field, 2)
	dst = pbVarint(dst, uint64(len(v)))
	return append(dst, v...)
}

func pbMessage(dst []byte, field int, msg []byte) []byte {
	dst = pbTag(dst, field, 2)
	dst = pbVarint(dst, uint64(len(msg)))
	return append(dst, msg...)
}

type statusSample struct {
	Time           int64
	SystemCPU      float32
	ProcessCPU     float32
	TotalMem       uint64
	UsedMem        uint64
	NetInTransfer  uint64
	NetOutTransfer uint64
	NetInSpeed     uint64
	NetOutSpeed    uint64
	ProcessUsedMem uint64
}

func encodeStatusHistorySample(s statusSample) []byte {
	var b []byte
	b = pbUint(b, 1, uint64(s.Time))
	b = pbFloat(b, 2, s.SystemCPU)
	b = pbFloat(b, 3, s.ProcessCPU)
	b = pbUint(b, 4, s.TotalMem)
	b = pbUint(b, 5, s.UsedMem)
	b = pbUint(b, 6, s.NetInTransfer)
	b = pbUint(b, 7, s.NetOutTransfer)
	b = pbUint(b, 8, s.NetInSpeed)
	b = pbUint(b, 9, s.NetOutSpeed)
	b = pbUint(b, 10, s.ProcessUsedMem)
	return b
}

type statusSnapshot struct {
	OK             bool
	Error          string
	TotalMem       uint64
	UsedMem        uint64
	UsedCPU        float32
	ProcessCPU     float32
	Goroutines     uint64
	ProcessUsedMem uint64
	NetIn          uint64
	NetOut         uint64
	NetInSpeed     uint64
	NetOutSpeed    uint64
	HandleCount    uint64
	NumGC          uint64
	NumForcedGC    uint32
	HeapInuse      uint64
	RunTime        string
	QueryTime      string
	SwapState      string
	SwapKind       string
	SwapTotal      uint64
	SwapUsed       uint64
	History        []statusSample
}

func encodeStatusSnapshot(s statusSnapshot) []byte {
	var b []byte
	b = pbUint(b, 1, boolToUint(s.OK))
	b = pbString(b, 2, s.Error)
	b = pbUint(b, 3, s.TotalMem)
	b = pbUint(b, 4, s.UsedMem)
	b = pbFloat(b, 5, s.UsedCPU)
	b = pbFloat(b, 6, s.ProcessCPU)
	b = pbUint(b, 7, s.Goroutines)
	b = pbUint(b, 8, s.ProcessUsedMem)
	b = pbUint(b, 9, s.NetIn)
	b = pbUint(b, 10, s.NetOut)
	b = pbUint(b, 11, s.NetInSpeed)
	b = pbUint(b, 12, s.NetOutSpeed)
	b = pbUint(b, 13, s.HandleCount)
	b = pbUint(b, 14, s.NumGC)
	b = pbUint(b, 15, s.HeapInuse)
	b = pbString(b, 16, s.RunTime)
	b = pbString(b, 17, s.QueryTime)
	b = pbString(b, 18, s.SwapState)
	b = pbString(b, 19, s.SwapKind)
	b = pbUint(b, 20, s.SwapTotal)
	b = pbUint(b, 21, s.SwapUsed)
	for _, h := range s.History {
		b = pbMessage(b, 50, encodeStatusHistorySample(h))
	}
	return b
}

func boolToUint(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// ---- metrics collection ----

type sysMetricsSampler struct {
	startTime time.Time
	history   []statusSample
}

func newSysMetricsSampler() *sysMetricsSampler {
	return &sysMetricsSampler{startTime: time.Now()}
}

// procMetricsSnapshot is the shared cached /proc-derived gauge snapshot. High
// frequency admin status polling and each status WebSocket connection reuse the
// same readings instead of re-reading /proc and calling runtime.ReadMemStats on
// every request. 250ms keeps the UI live while removing almost all syscalls/GC.
type procMetricsSnapshot struct {
	totalMem    uint64
	usedMem     uint64
	sysCPU      float32
	netIn       uint64
	netOut      uint64
	netInSpeed  uint64
	netOutSpeed uint64
	procMem     uint64
	handleCount uint64
	numGC       uint64
	numForcedGC uint32
	heapInuse   uint64
}

const procMetricsTTL = 250 * time.Millisecond

var procMetricsCache struct {
	mu             sync.Mutex
	valid          bool
	at             time.Time
	lastTotalTicks uint64
	lastIdleTicks  uint64
	lastNetIn      uint64
	lastNetOut     uint64
	data           procMetricsSnapshot
}

func getProcMetrics(now time.Time) procMetricsSnapshot {
	c := &procMetricsCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.valid && now.Sub(c.at) < procMetricsTTL {
		return c.data
	}
	total, used := readMemInfo()
	totalTicks, idleTicks := readCPUTicks()
	var sysCPU float32
	if c.valid && totalTicks > c.lastTotalTicks && idleTicks >= c.lastIdleTicks {
		dt := totalTicks - c.lastTotalTicks
		di := idleTicks - c.lastIdleTicks
		if di > dt {
			di = dt
		}
		usedTicks := dt - di
		sysCPU = float32(float64(usedTicks) / float64(dt) * 100.0)
	}
	c.lastTotalTicks, c.lastIdleTicks = totalTicks, idleTicks
	netIn, netOut := readNetDev()
	var inSpeed, outSpeed uint64
	if c.valid {
		if netIn >= c.lastNetIn {
			inSpeed = netIn - c.lastNetIn
		}
		if netOut >= c.lastNetOut {
			outSpeed = netOut - c.lastNetOut
		}
	}
	c.lastNetIn, c.lastNetOut = netIn, netOut
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	procMem := readSelfRSS()
	if procMem == 0 {
		procMem = ms.Sys
	}
	c.data = procMetricsSnapshot{
		totalMem: total, usedMem: used, sysCPU: sysCPU,
		netIn: netIn, netOut: netOut, netInSpeed: inSpeed, netOutSpeed: outSpeed,
		procMem: procMem, handleCount: countOpenFDs(),
		numGC: uint64(ms.NumGC), numForcedGC: ms.NumForcedGC, heapInuse: ms.HeapInuse,
	}
	c.at = now
	c.valid = true
	return c.data
}

func invalidateProcMetricsCache() {
	procMetricsCache.mu.Lock()
	procMetricsCache.valid = false
	procMetricsCache.mu.Unlock()
}

func readMemInfo() (total, available uint64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			available = v * 1024
		}
	}
	used := uint64(0)
	if total > available {
		used = total - available
	}
	return total, used
}

func readCPUTicks() (total, idle uint64) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return 0, 0
	}
	for i, f := range fields[1:] {
		v, _ := strconv.ParseUint(f, 10, 64)
		total += v
		if i == 3 || i == 4 {
			idle += v
		}
	}
	return total, idle
}

func readNetDev() (in, out uint64) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		in += rx
		out += tx
	}
	return in, out
}

func readSelfRSS() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) < 2 {
		return 0
	}
	pages, _ := strconv.ParseUint(fields[1], 10, 64)
	return pages * uint64(os.Getpagesize())
}

func countOpenFDs() uint64 {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	return uint64(len(entries))
}

func (s *sysMetricsSampler) snapshot() statusSnapshot {
	now := time.Now()
	m := getProcMetrics(now)
	sample := statusSample{
		Time:           now.Unix(),
		SystemCPU:      m.sysCPU,
		ProcessCPU:     0,
		TotalMem:       m.totalMem,
		UsedMem:        m.usedMem,
		NetInTransfer:  m.netIn,
		NetOutTransfer: m.netOut,
		NetInSpeed:     m.netInSpeed,
		NetOutSpeed:    m.netOutSpeed,
		ProcessUsedMem: m.procMem,
	}
	s.history = append(s.history, sample)
	if len(s.history) > 120 {
		s.history = s.history[len(s.history)-120:]
	}
	return statusSnapshot{
		OK:             true,
		TotalMem:       m.totalMem,
		UsedMem:        m.usedMem,
		UsedCPU:        m.sysCPU,
		ProcessCPU:     0,
		Goroutines:     uint64(runtime.NumGoroutine()),
		ProcessUsedMem: m.procMem,
		NetIn:          m.netIn,
		NetOut:         m.netOut,
		NetInSpeed:     m.netInSpeed,
		NetOutSpeed:    m.netOutSpeed,
		HandleCount:    m.handleCount,
		NumGC:          m.numGC,
		NumForcedGC:    m.numForcedGC,
		HeapInuse:      m.heapInuse,
		RunTime:        time.Since(s.startTime).Truncate(time.Second).String(),
		QueryTime:      now.Format("2006-01-02 15:04:05"),
		SwapState:      "inactive",
		SwapKind:       "swap",
		History:        append([]statusSample(nil), s.history...),
	}
}

func gzipBytes(in []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(in)
	_ = zw.Close()
	return buf.Bytes()
}

func (s *Server) handleStatusWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	ticket := r.URL.Query().Get("Lucky-Temp-Access-Ticket")
	if ticket == "" {
		writeJSON(w, 200, map[string]any{"msg": "login invalid", "ret": -1})
		return
	}
	if !s.tickets.consume(ticket, "/api/status/ws", http.MethodGet) {
		writePlain(w, http.StatusUnauthorized, "invalid ticket")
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
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		return
	}
	_ = rw.Flush()

	// Reader goroutine: handles close/ping and terminates on client disconnect.
	closed := make(chan struct{})
	var closeOnce sync.Once
	stop := func() { closeOnce.Do(func() { close(closed) }) }
	go func() {
		defer stop()
		for {
			_ = conn.SetReadDeadline(time.Now().Add(120 * time.Second))
			op, payload, err := wsReadFrame(rw.Reader)
			if err != nil {
				return
			}
			switch op {
			case 0x8:
				_ = wsWriteFrame(rw.Writer, 0x8, payload)
				return
			case 0x9:
				_ = wsWriteFrame(rw.Writer, 0xA, payload)
			case 0x1:
				// Ignore text commands for now.
			}
		}
	}()

	sampler := newSysMetricsSampler()
	sendFrame := func() bool {
		payload := gzipBytes(encodeStatusSnapshot(sampler.snapshot()))
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := wsWriteFrame(rw.Writer, 0x2, payload); err != nil {
			return false
		}
		return true
	}
	if !sendFrame() {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-closed:
			return
		case <-ticker.C:
			if !sendFrame() {
				return
			}
		}
	}
}

// wsReadFrame reads a single masked/unmasked client WebSocket frame.
func wsReadFrame(r *bufio.Reader) (byte, []byte, error) {
	hdr := make([]byte, 2)
	if _, err := r.Read(hdr); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	n := int(hdr[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := r.Read(b[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := r.Read(b[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint64(b[:]))
	}
	if n > 16<<20 {
		return 0, nil, fmt.Errorf("frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err := r.Read(mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := r.Read(payload); err != nil {
			return 0, nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, nil
}
