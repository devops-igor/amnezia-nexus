package xray

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const defaultContainerCacheTTL = 5 * time.Minute

var errObservationSuperseded = errors.New("xray container status superseded by a lifecycle operation")

// The epoch belongs to the server, not the cached answer: it survives clearing
// and expiry, including when a mutation races the very first observation.
type containerObservation struct {
	epoch        uint64
	mutations    int
	negative     string
	expiresAt    time.Time
	publications *sync.WaitGroup // Admitted finalizers only; never the SSH probes.
}

func (o containerObservation) current(epoch uint64) bool {
	return o.epoch == epoch && o.mutations == 0
}

type xrayContainerCache struct {
	mu    sync.RWMutex
	cache map[string]containerObservation
}

func newXrayContainerCache() *xrayContainerCache {
	return &xrayContainerCache{cache: make(map[string]containerObservation)}
}

// read captures the epoch and, for non-explicit reads only, an unexpired
// negative observation. A read during a mutation cannot measure settled state.
func (c *xrayContainerCache) read(key string, fresh bool) (uint64, string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry := c.cache[key]
	if entry.mutations != 0 {
		return 0, "", errObservationSuperseded
	}
	if !fresh && time.Now().Before(entry.expiresAt) {
		return entry.epoch, entry.negative, nil
	}
	return entry.epoch, "", nil
}

// publish is also the final validation before returning a host result. A
// running measurement retires a prior negative instead of caching its details.
func (c *xrayContainerCache) publish(key string, epoch uint64, state string) error {
	if key == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.cache[key]
	if !entry.current(epoch) {
		return errObservationSuperseded
	}
	entry.negative, entry.expiresAt = "", time.Time{}
	if state != models.ContainerStateRunning {
		entry.negative, entry.expiresAt = state, time.Now().Add(defaultContainerCacheTTL)
	}
	c.cache[key] = entry
	return nil
}

// ServerStatusSnapshot carries the lifecycle epoch across the composed server check.
type ServerStatusSnapshot struct {
	cache     *xrayContainerCache
	key       string
	epoch     uint64
	unsettled bool
}

// SnapshotServerStatus captures the epoch before loading the server or probing it.
// When Xray is not configured, there are no lifecycle writers using this fence.
func (m *XrayManager) SnapshotServerStatus(serverID int64) ServerStatusSnapshot {
	if m == nil || m.containerCache == nil {
		return ServerStatusSnapshot{}
	}
	key := xrayStatusKey(&models.Server{ID: serverID})
	epoch, _, err := m.containerCache.read(key, true)
	return ServerStatusSnapshot{cache: m.containerCache, key: key, epoch: epoch, unsettled: err != nil}
}

// BeginPublication admits local discovery and the response decision together.
// Nil means the snapshot is superseded. Otherwise defer the returned release;
// no SSH or HTTP output belongs in this scope.
func (s ServerStatusSnapshot) BeginPublication() func() {
	if s.cache == nil {
		return func() {}
	}
	if s.unsettled {
		return nil
	}
	return s.cache.beginPublication(s.key, s.epoch)
}

func (c *xrayContainerCache) beginPublication(key string, epoch uint64) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.cache[key]
	if !entry.current(epoch) {
		return nil
	}
	if entry.publications == nil {
		entry.publications = new(sync.WaitGroup)
		c.cache[key] = entry
	}
	entry.publications.Add(1)
	return entry.publications.Done
}

// beginMutation fences old probes before a command can reach the host, and
// prevents new observations until the caller releases the returned function.
// Track overlapping attempts so an earlier completion cannot reopen reads.
func (c *xrayContainerCache) beginMutation(key string) func() {
	if key == "" {
		return func() {}
	}
	c.mu.Lock()
	entry := c.cache[key]
	entry.epoch++
	entry.mutations++
	entry.negative, entry.expiresAt = "", time.Time{}
	c.cache[key] = entry
	c.mu.Unlock()
	// No new publication can register while mutations is nonzero. A publication
	// already admitted must finish before any lifecycle effect may run. Wait outside
	// the mutex so other servers, probes, and overlapping mutations can still enter.
	if entry.publications != nil {
		entry.publications.Wait()
	}
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		entry := c.cache[key]
		entry.mutations--
		c.cache[key] = entry
	}
}

func xrayStatusKey(server *models.Server) string {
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
