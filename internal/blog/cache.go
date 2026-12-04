package blog

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/dnsclient"
)

type cacheEntry struct {
	Result    dnsclient.TXTResult `json:"result"`
	ExpiresAt time.Time           `json:"expires_at"`
}

type CachedLookup struct {
	inner   TXTLookup
	path    string
	mu      sync.Mutex
	entries map[string]cacheEntry
	dirty   bool
}

func NewCachedLookup(inner TXTLookup, cacheDir string) *CachedLookup {
	c := &CachedLookup{
		inner:   inner,
		entries: make(map[string]cacheEntry),
	}
	if cacheDir != "" {
		c.path = filepath.Join(cacheDir, "dns-cache.json")
		c.load()
	}
	return c
}

func (c *CachedLookup) LookupTXT(ctx context.Context, name string) (dnsclient.TXTResult, error) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	now := time.Now()

	c.mu.Lock()
	if entry, ok := c.entries[key]; ok {
		if now.Before(entry.ExpiresAt) {
			res := entry.Result
			c.mu.Unlock()
			return res, nil
		}
		delete(c.entries, key)
		c.dirty = true
	}
	c.mu.Unlock()

	res, err := c.inner.LookupTXT(ctx, key)
	if err != nil {
		// Never cache errors/NXDOMAIN on disk to avoid persistent negative caching.
		return res, err
	}
	if len(res.Records) > 0 {
		ttl := computeCacheTTL(key, res.Records)
		if ttl > 0 {
			c.mu.Lock()
			c.entries[key] = cacheEntry{
				Result:    res,
				ExpiresAt: now.Add(ttl),
			}
			c.dirty = true
			c.mu.Unlock()
		}
	}
	return res, nil
}

func (c *CachedLookup) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path == "" || !c.dirty {
		return nil
	}
	now := time.Now()
	for k, v := range c.entries {
		if !now.Before(v.ExpiresAt) {
			delete(c.entries, k)
		}
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c.entries, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.path); err != nil {
		return err
	}
	c.dirty = false
	return nil
}

func (c *CachedLookup) Clear() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]cacheEntry)
	c.dirty = false
	if c.path != "" {
		if err := os.Remove(c.path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (c *CachedLookup) load() {
	data, err := os.ReadFile(c.path)
	if err != nil {
		return
	}
	var loaded map[string]cacheEntry
	if err := json.Unmarshal(data, &loaded); err != nil {
		return
	}
	now := time.Now()
	for k, v := range loaded {
		if now.Before(v.ExpiresAt) {
			c.entries[k] = v
		}
	}
}

func computeCacheTTL(name string, recs []dnsclient.TXTRecord) time.Duration {
	var minTTL uint32 = recs[0].TTL
	for _, r := range recs[1:] {
		if r.TTL < minTTL {
			minTTL = r.TTL
		}
	}
	if minTTL == 0 {
		return 0
	}
	d := time.Duration(minTTL) * time.Second
	if strings.Contains(name, "._post._blog.") {
		// Immutable post manifests and chunks can be cached up to 24h.
		if d > 24*time.Hour {
			d = 24 * time.Hour
		}
		return d
	}
	// Mutable discovery records (_blog, _latest, _index, _pN) capped at 10m.
	if d > 10*time.Minute {
		d = 10 * time.Minute
	}
	return d
}
