package main

import (
	"fmt"
	"sync"
	"time"
)

type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Log       string `json:"log"`
	Time      string `json:"time"`
}

type LogBuffer struct {
	mu      sync.Mutex
	entries []LogEntry
	max     int
	sink    func(msg string, tsNanos int64)
}

func newLogBuffer(max int) *LogBuffer {
	if max <= 0 {
		max = 5000
	}
	return &LogBuffer{max: max}
}

func (lb *LogBuffer) setSink(fn func(msg string, tsNanos int64)) {
	lb.mu.Lock()
	lb.sink = fn
	lb.mu.Unlock()
}

func (lb *LogBuffer) Add(msg string) {
	tsNanos := time.Now().UnixNano()
	now := time.Now()
	if appLocation != nil {
		now = now.In(appLocation)
	}
	e := LogEntry{
		Timestamp: fmt.Sprintf("%d", tsNanos),
		Log:       msg,
		Time:      now.Format("2006/01/02 15:04:05"),
	}
	lb.mu.Lock()
	if len(lb.entries) >= lb.max {
		copy(lb.entries, lb.entries[len(lb.entries)-lb.max+1:])
		lb.entries = lb.entries[:lb.max-1]
	}
	lb.entries = append(lb.entries, e)
	sink := lb.sink
	lb.mu.Unlock()
	if sink != nil {
		sink(msg, tsNanos)
	}
}

func (lb *LogBuffer) List() []LogEntry {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	out := make([]LogEntry, len(lb.entries))
	copy(out, lb.entries)
	return out
}

func (lb *LogBuffer) Count() int {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return len(lb.entries)
}
