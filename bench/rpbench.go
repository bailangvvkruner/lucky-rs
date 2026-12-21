package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:17502", "target")
	path := flag.String("path", "/", "path")
	conc := flag.Int("c", 32, "concurrency")
	durSec := flag.Float64("d", 3.0, "duration")
	flag.Parse()
	req := []byte("GET " + *path + " HTTP/1.1\r\nHost: bench\r\nConnection: keep-alive\r\nUser-Agent: rawbench/1\r\nAccept: */*\r\n\r\n")
	var total, ok200, connErr, bytesOut int64
	var mu sync.Mutex
	codes := map[int]int64{}
	lats := make([][]float64, *conc)
	var wg sync.WaitGroup
	start := time.Now()
	deadline := start.Add(time.Duration(*durSec * float64(time.Second)))
	for i := 0; i < *conc; i++ {
		wg.Add(1)
		go func(wi int) {
			defer wg.Done()
			conn, err := net.Dial("tcp", *addr)
			if err != nil {
				atomic.AddInt64(&connErr, 1)
				return
			}
			defer conn.Close()
			br := bufio.NewReaderSize(conn, 64*1024)
			ls := make([]float64, 0, 4096)
			for time.Now().Before(deadline) {
				conn.SetWriteDeadline(deadline.Add(2 * time.Second))
				conn.SetReadDeadline(deadline.Add(2 * time.Second))
				t0 := time.Now()
				if _, err := conn.Write(req); err != nil {
					atomic.AddInt64(&connErr, 1)
					break
				}
				line, err := br.ReadSlice('\n')
				if err != nil {
					atomic.AddInt64(&connErr, 1)
					break
				}
				code := -1
				if len(line) >= 12 && bytes.HasPrefix(line, []byte("HTTP/1.")) {
					parts := strings.Fields(string(line))
					if len(parts) >= 2 {
						if n, e := strconv.Atoi(parts[1]); e == nil {
							code = n
						}
					}
				}
				if code < 0 {
					atomic.AddInt64(&connErr, 1)
					break
				}
				cl := -1
				bad := false
				for {
					h, err := br.ReadSlice('\n')
					if err != nil {
						bad = true
						break
					}
					if len(h) <= 2 {
						break
					}
					if len(h) > 15 && strings.EqualFold(string(h[:15]), "Content-Length:") {
						v := strings.TrimSpace(string(h[15:]))
						if n, e := strconv.Atoi(v); e == nil {
							cl = n
						}
					}
				}
				if bad {
					atomic.AddInt64(&connErr, 1)
					break
				}
				if cl >= 0 {
					if cl > 0 {
						if _, err := br.Discard(cl); err != nil {
							atomic.AddInt64(&connErr, 1)
							break
						}
					}
				} else {
					atomic.AddInt64(&connErr, 1)
					break
				}
				atomic.AddInt64(&total, 1)
				mu.Lock()
				codes[code]++
				mu.Unlock()
				if code == 200 {
					atomic.AddInt64(&ok200, 1)
					atomic.AddInt64(&bytesOut, int64(cl))
					ls = append(ls, float64(time.Since(t0).Microseconds())/1000.0)
				}
			}
			lats[wi] = ls
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	var all []float64
	for _, ls := range lats {
		all = append(all, ls...)
	}
	sort.Float64s(all)
	pct := func(p float64) float64 {
		if len(all) == 0 {
			return 0
		}
		i := int(float64(len(all)-1) * p)
		return float64(int(all[i]*100)) / 100
	}
	out := map[string]any{"addr": *addr, "path": *path, "concurrency": *conc, "seconds": elapsed, "requests": total, "ok200": ok200, "connErrors": connErr, "codes": codes, "rps_total": int64(float64(total) / elapsed), "rps_200": int64(float64(ok200) / elapsed), "mbps": float64(int(float64(bytesOut)/elapsed/1e6*10)) / 10, "p50_ms": pct(0.5), "p95_ms": pct(0.95), "p99_ms": pct(0.99)}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	os.Exit(0)
}
