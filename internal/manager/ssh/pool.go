package ssh

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

var (
	// ErrPoolClosed is returned when operations are attempted on a closed pool.
	ErrPoolClosed = errors.New("ssh client pool is closed")

	// livePools counts the pools whose lifecycle goroutines are running. It is
	// the process-wide half of the observable closure contract: a closed pool
	// stops counting the moment its last maintainer exits.
	livePools atomic.Int32
)

// LivePoolCount reports how many SSH pools currently have running lifecycle
// goroutines.
//
// A pool that has been closed is not counted, so this is the observable form of
// the closure contract: a caller that builds exactly one pool and closes it sees
// the count return to where it started. A constructor that quietly builds a
// second pool shows up here as a count that never comes back down.
func LivePoolCount() int {
	return int(livePools.Load())
}

// PoolConfig configures the SSHClientPool lifecycle.
type PoolConfig struct {
	IdleTimeout     time.Duration // Duration after which idle connections are closed (default 5m)
	KeepAlivePeriod time.Duration // Interval to send keepalive pings (default 30s)
	SweepInterval   time.Duration // Interval to sweep expired connections (default 1m)
	ReplyTimeout    time.Duration // Budget for one liveness exchange (default 5s)
}

type pooledEntry struct {
	client     *Client
	key        string
	serverID   *int64
	cfg        Config
	lastActive time.Time
}

// SSHClientPool manages a thread-safe pool of reusable SSH connections with keepalive and idle eviction.
//
//nolint:revive
type SSHClientPool struct {
	mu     sync.RWMutex
	conns  map[string]*pooledEntry
	cfg    PoolConfig
	store  HostKeyStore
	stopCh chan struct{}
	// maintainersLeft counts the lifecycle goroutines that have not exited yet,
	// and maintainersDone is closed by the last one. Close waits on that
	// signal rather than on a clock, so "the keepalive and sweep loops have
	// stopped" is an ordered observation instead of a timing assumption.
	maintainersLeft atomic.Int32
	maintainersDone chan struct{}
	closed          bool
}

// NewSSHClientPool creates a new SSHClientPool and starts background maintainer routines.
func NewSSHClientPool(cfg PoolConfig, store HostKeyStore) *SSHClientPool {
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.KeepAlivePeriod <= 0 {
		cfg.KeepAlivePeriod = 30 * time.Second
	}
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = 1 * time.Minute
	}
	if cfg.ReplyTimeout <= 0 {
		cfg.ReplyTimeout = defaultReplyTimeout
	}

	p := &SSHClientPool{
		conns:           make(map[string]*pooledEntry),
		cfg:             cfg,
		store:           store,
		stopCh:          make(chan struct{}),
		maintainersDone: make(chan struct{}),
	}

	p.maintainersLeft.Store(2)
	livePools.Add(1)
	go p.runMaintainer(p.keepAliveLoop)
	go p.runMaintainer(p.sweepLoop)

	return p
}

// runMaintainer runs one lifecycle loop and records its exit, so the pool can
// report that both loops have stopped without anyone guessing how long they take.
func (p *SSHClientPool) runMaintainer(loop func()) {
	defer p.maintainerExited()
	loop()
}

func (p *SSHClientPool) maintainerExited() {
	if p.maintainersLeft.Add(-1) == 0 {
		livePools.Add(-1)
		close(p.maintainersDone)
	}
}

// PoolKey generates a deterministic lookup key for a server connection.
func PoolKey(host string, port int, user string) string {
	if port <= 0 {
		port = 22
	}
	if user == "" {
		user = "root"
	}
	return fmt.Sprintf("%s:%d:%s", host, port, user)
}

// ServerPoolKey generates a lookup key from a models.Server instance.
func ServerPoolKey(server *models.Server) string {
	if server == nil {
		return ""
	}
	return fmt.Sprintf("server:%d:%s:%d:%s", server.ID, server.Host, server.SSHPort, server.SSHUser)
}

// Get retrieves or creates an active SSHClient for a models.Server.
func (p *SSHClientPool) Get(ctx context.Context, server *models.Server) (SSHClient, error) {
	if server == nil {
		return nil, errors.New("server cannot be nil")
	}

	cfg := Config{
		Host:            server.Host,
		Port:            server.SSHPort,
		User:            server.SSHUser,
		Password:        server.SSHPass,
		PrivateKey:      server.SSHKey,
		ServerID:        &server.ID,
		Store:           p.store,
		Timeout:         15 * time.Second,
		KeepAlivePeriod: p.cfg.KeepAlivePeriod,
		ReplyTimeout:    p.cfg.ReplyTimeout,
		// Checkout refuses before validating or returning a cached connection.
		ProviderAbsent: server.ProviderAbsent(),
	}

	cfg.presenceStore, _ = p.store.(ProviderPresenceStore)
	key := ServerPoolKey(server)
	client, err := p.getOrCreate(ctx, key, cfg)
	if err != nil {
		return nil, err
	}
	return client, nil
}

// GetWithConfig retrieves or creates an active SSHClient with custom Config parameters.
func (p *SSHClientPool) GetWithConfig(ctx context.Context, cfg Config) (SSHClient, error) {
	if cfg.Store == nil && p.store != nil {
		cfg.Store = p.store
	}
	cfg.presenceStore, _ = p.store.(ProviderPresenceStore)
	var key string
	if cfg.ServerID != nil {
		key = fmt.Sprintf("server:%d:%s:%d:%s", *cfg.ServerID, cfg.Host, cfg.Port, cfg.User)
	} else {
		key = PoolKey(cfg.Host, cfg.Port, cfg.User)
	}

	client, err := p.getOrCreate(ctx, key, cfg)
	if err != nil {
		return nil, err
	}
	return client, nil
}

func (p *SSHClientPool) getOrCreate(ctx context.Context, key string, cfg Config) (*Client, error) {
	// This admission dominates every cache lookup, validation and dial. Refusal
	// parks the entry: it neither closes it nor changes its activity timestamp.
	if err := checkProviderPresence(ctx, cfg); err != nil {
		return nil, err
	}
	// The transport's own authority follows the shared admission, still before
	// the cache is consulted: a pinned checkout must never hand out a warm entry
	// that another enrollment established.
	if err := checkPinnedAuthority(ctx, cfg); err != nil {
		return nil, err
	}
	cached, err := p.cachedClient(ctx, key, cfg)
	if err != nil {
		return nil, err
	}
	if cached != nil {
		if err := checkCheckoutAuthority(ctx, cfg); err != nil {
			return nil, err
		}
		return cached, nil
	}
	client, err := dialClient(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pool failed to dial %s: %w", key, err)
	}
	if err := checkCheckoutAuthority(ctx, cfg); err != nil {
		_ = client.Close() // Never published; no operation owns this transport.
		return nil, err
	}
	return p.publishClient(ctx, key, cfg, client)
}

// checkCheckoutAuthority is the full authority for a checkout that has already
// done I/O: the shared provider-absence boundary and, for a pinned transport,
// its own enrollment authority. Both are re-read after every exchange, because
// that is the only moment a result can be learned to have been retired.
func checkCheckoutAuthority(ctx context.Context, cfg Config) error {
	if err := checkProviderPresence(ctx, cfg); err != nil {
		return err
	}
	return checkPinnedAuthority(ctx, cfg)
}

// checkPinnedAuthority admits only the transport's own pinned enrollment. It is
// the part of checkout authority that a cache hit or a fresh dial can invalidate
// on its own, so getOrCreate applies it before the cache and again after I/O.
func checkPinnedAuthority(ctx context.Context, cfg Config) error {
	if cfg.dnsPilot == nil {
		return nil
	}
	return checkDNSPilotPin(ctx, cfg.Store, cfg.dnsPilot.binding)
}

func (p *SSHClientPool) cachedClient(ctx context.Context, key string, cfg Config) (*Client, error) {
	p.mu.RLock()
	entry, closed := p.conns[key], p.closed
	p.mu.RUnlock()
	if closed {
		return nil, ErrPoolClosed
	}
	if entry == nil {
		return nil, nil
	}
	if cfg.dnsPilot != nil && entry.client.dnsPilotBinding != cfg.dnsPilot.binding {
		return p.replaceRejected(key, entry)
	}
	alive, err := entry.client.alive(ctx)
	if err != nil && !errors.Is(err, errLivenessUnresponsive) {
		return nil, err // A refused or unmeasured validation parks rather than retires the entry.
	}
	if err != nil || !alive {
		return p.replaceRejected(key, entry)
	}
	p.mu.Lock()
	if p.closed || p.conns[key] != entry {
		p.mu.Unlock()
		return nil, nil
	}
	entry.lastActive = time.Now()
	p.mu.Unlock()
	return entry.client, nil
}

// replaceRejected drops a cached connection that must not be handed out again -
// a dead transport, or a socket that admitted the exchange and never completed
// it. Work already running on it is never interrupted: that checkout is refused
// and the next acquisition replaces the connection once it is idle.
func (p *SSHClientPool) replaceRejected(key string, entry *pooledEntry) (*Client, error) {
	if entry.client.InUse() {
		return nil, fmt.Errorf("%w: the connection is carrying work in flight", errLivenessUnknown)
	}
	p.retire(key, entry)
	return nil, nil // A cache miss: checkout dials a fresh, validated connection.
}

// retire removes entry from the pool when it is still the entry under key and
// closes it. The caller has established that no operation is running on it.
func (p *SSHClientPool) retire(key string, entry *pooledEntry) {
	p.mu.Lock()
	if p.closed || p.conns[key] != entry {
		p.mu.Unlock()
		return
	}
	delete(p.conns, key)
	p.mu.Unlock()
	_ = entry.client.Close()
}

func (p *SSHClientPool) publishClient(ctx context.Context, key string, cfg Config, client *Client) (*Client, error) {
	p.mu.Lock()
	closed := p.closed
	_, exists := p.conns[key]
	if !closed && !exists {
		p.conns[key] = &pooledEntry{client: client, key: key, serverID: cfg.ServerID, cfg: cfg, lastActive: time.Now()}
	}
	p.mu.Unlock()
	if closed {
		_ = client.Close()
		return nil, ErrPoolClosed
	}
	if exists {
		_ = client.Close()
		// Re-enter admission and validation for the winning entry.
		return p.getOrCreate(ctx, key, cfg)
	}
	return client, nil
}

// Remove closes and evicts a specific connection by server ID.
func (p *SSHClientPool) Remove(serverID int64) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for k, entry := range p.conns {
		if entry.serverID != nil && *entry.serverID == serverID {
			if entry.client != nil {
				_ = entry.client.Close()
			}
			delete(p.conns, k)
		}
	}
}

// RemoveByKey closes and evicts a connection by its pool key.
func (p *SSHClientPool) RemoveByKey(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if entry, ok := p.conns[key]; ok {
		if entry.client != nil {
			_ = entry.client.Close()
		}
		delete(p.conns, key)
	}
}

// Len returns the number of active pooled connections.
func (p *SSHClientPool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.conns)
}

// Close closes all pooled connections and shuts down background workers.
//
// It returns only after both lifecycle goroutines have exited, so a caller that
// closes the pool has no keepalive or sweep pass left running behind it. The
// call is idempotent: every caller waits for the same stopped signal, and only
// the first one performs the teardown.
func (p *SSHClientPool) Close() error {
	p.mu.Lock()
	var errs []error
	if !p.closed {
		p.closed = true
		close(p.stopCh)
		for k, entry := range p.conns {
			if entry.client != nil {
				if err := entry.client.Close(); err != nil {
					errs = append(errs, err)
				}
			}
			delete(p.conns, k)
		}
	}
	p.mu.Unlock()

	<-p.maintainersDone

	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (p *SSHClientPool) keepAliveLoop() {
	ticker := time.NewTicker(p.cfg.KeepAlivePeriod)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.pingAll()
		}
	}
}

func (p *SSHClientPool) pingAll() {
	ctx := context.Background()
	p.mu.RLock()
	entries := make([]*pooledEntry, 0, len(p.conns))
	for _, entry := range p.conns {
		entries = append(entries, entry)
	}
	p.mu.RUnlock()

	var deadEntries []*pooledEntry
	for _, entry := range entries {
		alive, err := entry.client.alive(ctx)
		if err != nil {
			if errors.Is(err, errLivenessUnresponsive) {
				// The socket admitted the exchange and never completed it: it is
				// replaceable, so retire it through the same in-flight-safe path as a
				// completed dead verdict.
				deadEntries = append(deadEntries, entry)
				continue
			}
			// A refusal or an unanswered observation is unknown, not dead:
			// park without traffic, eviction or interrupting existing work.
			continue
		}
		if !alive {
			deadEntries = append(deadEntries, entry)
		}
	}

	for _, entry := range deadEntries {
		// Even a completed dead verdict may not cut off work that is already
		// running: retiring the transport here would destroy the exit status of
		// the command it is carrying. A later cycle retires it once idle, and the
		// idle sweep is the backstop.
		if entry.client.InUse() {
			continue
		}
		p.retire(entry.key, entry)
	}
}

func (p *SSHClientPool) sweepLoop() {
	ticker := time.NewTicker(p.cfg.SweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.sweepIdle()
		}
	}
}

func (p *SSHClientPool) sweepIdle() {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	for key, entry := range p.conns {
		if entry.client != nil {
			if clientLastActive := entry.client.GetLastActive(); clientLastActive.After(entry.lastActive) {
				entry.lastActive = clientLastActive
			}
			if entry.client.InUse() {
				continue
			}
		}

		if now.Sub(entry.lastActive) > p.cfg.IdleTimeout {
			if entry.client != nil {
				_ = entry.client.Close()
			}
			delete(p.conns, key)
		}
	}
}
