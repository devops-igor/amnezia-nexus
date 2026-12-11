package xray

import (
	"fmt"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const defaultContainerCacheTTL = 5 * time.Minute

type containerCacheEntry struct {
	exists    bool
	running   bool
	expiresAt time.Time
}

type xrayContainerCache struct {
	mu    sync.RWMutex
	cache map[string]containerCacheEntry
}

func newXrayContainerCache() *xrayContainerCache {
	return &xrayContainerCache{
		cache: make(map[string]containerCacheEntry),
	}
}

// get returns the cached observation: whether the container existed, whether it
// was running, and whether an unexpired entry was found at all.
func (c *xrayContainerCache) get(key string) (exists, running, ok bool) {
	if key == "" {
		return false, false, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cache == nil {
		return false, false, false
	}
	entry, hit := c.cache[key]
	if !hit || time.Now().After(entry.expiresAt) {
		return false, false, false
	}
	return entry.exists, entry.running, true
}

func (c *xrayContainerCache) set(key string, exists, running bool) {
	if key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = make(map[string]containerCacheEntry)
	}
	c.cache[key] = containerCacheEntry{
		exists:    exists,
		running:   running,
		expiresAt: time.Now().Add(defaultContainerCacheTTL),
	}
}

func (c *xrayContainerCache) invalidate(key string) {
	if key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.cache, key)
}

func (c *xrayContainerCache) keyForServer(server *models.Server) string {
	if server == nil {
		return ""
	}
	if server.ID != 0 {
		return fmt.Sprintf("id:%d", server.ID)
	}
	if server.Host != "" {
		return fmt.Sprintf("host:%s:%d", server.Host, server.SSHPort)
	}
	return ""
}
