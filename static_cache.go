package main

import (
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	staticCacheMaxFileSize  = 64 << 10
	staticCacheMaxTotalSize = 16 << 20
	staticCacheRevalidate   = 2 * time.Second
)

type staticFileEntry struct {
	data        []byte
	contentType string
	modTime     time.Time
	size        int64
	verifiedAt  time.Time
}

type staticFileCache struct {
	mu       sync.RWMutex
	reloadMu sync.Mutex
	entries  map[string]*staticFileEntry
	total    int64
}

func (c *staticFileCache) peek(full string, now time.Time) *staticFileEntry {
	c.mu.RLock()
	e := c.entries[full]
	c.mu.RUnlock()
	if e != nil && now.Sub(e.verifiedAt) < staticCacheRevalidate {
		return e
	}
	return nil
}

func (c *staticFileCache) removeLocked(full string) {
	if old := c.entries[full]; old != nil {
		c.total -= int64(len(old.data))
		delete(c.entries, full)
	}
}

func (c *staticFileCache) remove(full string) {
	c.mu.Lock()
	c.removeLocked(full)
	c.mu.Unlock()
}

func (c *staticFileCache) load(full string, st os.FileInfo, now time.Time) *staticFileEntry {
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if e := c.peek(full, now); e != nil {
		return e
	}
	c.mu.RLock()
	existing := c.entries[full]
	c.mu.RUnlock()
	if existing != nil && existing.size == st.Size() && existing.modTime.Equal(st.ModTime()) {
		ne := *existing
		ne.verifiedAt = now
		c.mu.Lock()
		if c.entries[full] == existing {
			c.entries[full] = &ne
		}
		c.mu.Unlock()
		return &ne
	}
	if st.Size() > staticCacheMaxFileSize {
		c.remove(full)
		return nil
	}
	data, err := os.ReadFile(full)
	if err != nil {
		c.remove(full)
		return nil
	}
	ct := mime.TypeByExtension(filepath.Ext(full))
	if ct == "" {
		ct = http.DetectContentType(data)
	}
	e := &staticFileEntry{data: data, contentType: ct, modTime: st.ModTime(), size: st.Size(), verifiedAt: now}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*staticFileEntry)
	}
	c.removeLocked(full)
	if c.total+int64(len(data)) <= staticCacheMaxTotalSize {
		c.entries[full] = e
		c.total += int64(len(data))
	}
	c.mu.Unlock()
	return e
}
