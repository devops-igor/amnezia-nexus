package database

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	peerSyncReceiptLifetime = 5 * time.Minute
	peerSyncAwaitTimeout    = 10 * time.Second
)

// PeerSyncGeneration identifies one live worker on a DB. Zero is not live.
type PeerSyncGeneration uint64

// PeerSyncResultKind describes an immutable operation outcome.
type PeerSyncResultKind uint8

const (
	PeerSyncResultUnknown PeerSyncResultKind = iota
	PeerSyncResultNoEffect
	PeerSyncResultConfirmed
	PeerSyncResultRefused
	PeerSyncResultSuperseded
	PeerSyncResultFailed
	PeerSyncResultUnavailable
	PeerSyncResultStopped
	PeerSyncResultCanceled
	PeerSyncResultTimedOut
	PeerSyncResultReleased
)

// PeerSyncResult contains no device, credential or caller-supplied error detail.
type PeerSyncResult struct {
	Kind PeerSyncResultKind
	Err  error
}

// PeerSyncReceipt is caller-owned and pointer-only. Its coordinator owns all
// mutable state; completed receipts retain no target payloads or request context.
type PeerSyncReceipt struct {
	_        sync.Mutex
	owner    *peerSyncCoordinator
	done     chan struct{}
	sealed   bool
	terminal bool
	writer   bool
	// Immutable for each admitted writer until finish; relevance is not known
	// until SQL completes, so this snapshot must not pin an empty scope.
	writerObserver *PeerSyncObserver
	writerRequired bool
	pinned         bool
	generation     PeerSyncGeneration
	members        []*peerSyncMember
	result         PeerSyncResult
	stopTimer      func() bool
	stopCancel     func() bool
	// confirmRequired records that a writer of this operation was admitted
	// while the store required live confirmation. Management-only operations
	// keep confirmationRequired false and retain their old no-observer
	// behavior.
	confirmRequired bool
	// requiredGrants names the connections whose Present grant the caller
	// declared to be this operation's purpose; provedGrants records the ones
	// an own Present member settled Confirmed for. Both are only read while
	// the coordinator mutex is held.
	requiredGrants map[string]struct{}
	provedGrants   map[string]struct{}
}

type peerSyncScopeKey struct{}

type peerSyncMember struct {
	obligation PeerSyncObligation
	receipt    *PeerSyncReceipt
	ready      bool
	retired    bool // exact predecessor proof, private to this pending member
	result     PeerSyncResult
}

// BeginPeerRuntimeChange carries an explicit DB-owned scope without changing
// ordinary context values or cancellation. Nested ownership is rejected.
func (d *DB) BeginPeerRuntimeChange(ctx context.Context) (context.Context, *PeerSyncReceipt) {
	c := &d.peerSync
	r := &PeerSyncReceipt{owner: c, done: make(chan struct{})}
	_, nested := ctx.Value(peerSyncScopeKey{}).(*PeerSyncReceipt)
	derived := context.WithValue(ctx, peerSyncScopeKey{}, r)
	c.mu.Lock()
	if nested {
		c.freeze(r, peerSyncResult(PeerSyncResultReleased, nil))
	} else if err := ctx.Err(); err != nil {
		c.freeze(r, peerSyncContextResult(err))
	} else {
		r.stopTimer = time.AfterFunc(peerSyncReceiptLifetime, func() {
			r.freeze(peerSyncResult(PeerSyncResultTimedOut, context.DeadlineExceeded))
		}).Stop
		r.stopCancel = context.AfterFunc(ctx, func() { r.freeze(peerSyncContextResult(ctx.Err())) })
	}
	c.unlock()
	return derived, r
}

// RequirePresentGrant declares that this operation's own purpose is to publish
// a Present effect for connectionID. In confirmation-required mode the
// operation may confirm only when one of its own Present obligations for that
// connection settled Confirmed; a satisfied Absence for the same row is not
// grant success. In management-only mode (no live confirmation required) this
// declaration has no effect. Call it before Seal so aggregation sees it.
func (r *PeerSyncReceipt) RequirePresentGrant(connectionID string) {
	if r == nil || connectionID == "" {
		return
	}
	c := r.owner
	c.mu.Lock()
	defer c.unlock()
	if r.terminal {
		return
	}
	if r.requiredGrants == nil {
		r.requiredGrants = make(map[string]struct{})
	}
	r.requiredGrants[connectionID] = struct{}{}
}

// WithoutPeerRuntimeScope returns a context that keeps cancellation, deadlines
// and ordinary values but drops this database's operation scope. Store-wide
// maintenance writes run under it so their obligations cannot join (or fail)
// the unrelated caller that happened to trigger them.
func WithoutPeerRuntimeScope(ctx context.Context) context.Context {
	if _, scoped := ctx.Value(peerSyncScopeKey{}).(*PeerSyncReceipt); !scoped {
		return ctx
	}
	return peerSyncScopeStripped{Context: ctx}
}

type peerSyncScopeStripped struct{ context.Context }

func (c peerSyncScopeStripped) Value(key any) any {
	if key == (peerSyncScopeKey{}) {
		return nil
	}
	return c.Context.Value(key)
}

func peerSyncContextResult(err error) PeerSyncResult {
	kind := PeerSyncResultCanceled
	if errors.Is(err, context.DeadlineExceeded) {
		kind = PeerSyncResultTimedOut
	}
	return peerSyncResult(kind, err)
}

// peerSyncResult deliberately discards untrusted detail. Only standard context
// sentinels survive in addition to the public synchronization sentinel.
func peerSyncResult(kind PeerSyncResultKind, cause error) PeerSyncResult {
	result := PeerSyncResult{Kind: kind}
	if kind == PeerSyncResultNoEffect || kind == PeerSyncResultConfirmed {
		return result
	}
	result.Err = ErrPeerRuntimeSync
	if errors.Is(cause, context.Canceled) {
		result.Err = peerSyncContextError{context.Canceled}
	} else if errors.Is(cause, context.DeadlineExceeded) {
		result.Err = peerSyncContextError{context.DeadlineExceeded}
	}
	return result
}

// A value wrapper keeps the shared terminal error immutable to callers.
type peerSyncContextError struct{ cause error }

func (e peerSyncContextError) Error() string {
	return ErrPeerRuntimeSync.Error() + ": " + e.cause.Error()
}
func (e peerSyncContextError) Unwrap() error        { return e.cause }
func (e peerSyncContextError) Is(target error) bool { return target == ErrPeerRuntimeSync }

// Seal ends membership assembly, but never discards unresolved targets.
func (r *PeerSyncReceipt) Seal() error {
	if r == nil {
		return ErrPeerRuntimeSync
	}
	c := r.owner
	c.mu.Lock()
	defer c.unlock()
	if r.terminal {
		return nil
	}
	if r.writer {
		return ErrPeerRuntimeSync
	}
	r.sealed = true
	c.aggregate(r)
	return nil
}

// Await waits only on this receipt, never on revisions, listeners or runtime
// locks. An already-published result wins over cancellation or timeout.
func (r *PeerSyncReceipt) Await(ctx context.Context) error {
	if err := r.Seal(); err != nil {
		return err
	}
	if result, ok := r.Result(); ok {
		return result.Err
	}
	timer := time.NewTimer(peerSyncAwaitTimeout)
	defer timer.Stop()
	select {
	case <-r.done:
	case <-ctx.Done():
		r.freeze(peerSyncContextResult(ctx.Err()))
	case <-timer.C:
		r.timeoutAwait()
	}
	result, _ := r.Result()
	return result.Err
}

// PeerSyncAwaitTimeouts counts actual receipt waits that exhausted their
// ten-second bound. Context deadlines and abandoned-scope expiry do not count.
func (d *DB) PeerSyncAwaitTimeouts() uint64 {
	c := &d.peerSync
	c.mu.Lock()
	defer c.unlock()
	return c.awaitTimeouts
}

func (r *PeerSyncReceipt) timeoutAwait() {
	c := r.owner
	c.mu.Lock()
	if !r.terminal {
		c.awaitTimeouts++
		c.freeze(r, peerSyncResult(PeerSyncResultTimedOut, context.DeadlineExceeded))
	}
	c.unlock()
}

// Result exposes only immutable terminal results.
func (r *PeerSyncReceipt) Result() (PeerSyncResult, bool) {
	if r == nil {
		return PeerSyncResult{}, false
	}
	c := r.owner
	c.mu.Lock()
	defer c.unlock()
	return r.result, r.terminal
}

// Release abandons observation, not the committed write or its dispatch duty.
func (r *PeerSyncReceipt) Release() {
	if r != nil {
		r.freeze(peerSyncResult(PeerSyncResultReleased, nil))
	}
}

func (r *PeerSyncReceipt) freeze(reason PeerSyncResult) {
	c := r.owner
	c.mu.Lock()
	c.freeze(r, reason)
	c.unlock()
}

// freeze preserves the earliest already-settled failure before lifecycle loss.
// The caller holds the coordinator mutex.
func (c *peerSyncCoordinator) freeze(r *PeerSyncReceipt, reason PeerSyncResult) {
	if r.terminal {
		return
	}
	for _, member := range r.members {
		if member.result.Kind > PeerSyncResultConfirmed {
			reason = member.result
			break
		}
	}
	c.complete(r, reason)
}

func (c *peerSyncCoordinator) aggregate(r *PeerSyncReceipt) {
	if !r.sealed || r.terminal {
		return
	}
	result := peerSyncResult(PeerSyncResultNoEffect, nil)
	if len(r.members) != 0 {
		result = peerSyncResult(PeerSyncResultConfirmed, nil)
	}
	for _, member := range r.members {
		if member.result.Kind == PeerSyncResultUnknown {
			return
		}
		if result.Kind <= PeerSyncResultConfirmed && member.result.Kind > PeerSyncResultConfirmed {
			result = member.result
		}
	}
	c.complete(r, r.requireGrantProof(result))
}

// requireGrantProof downgrades a confirmation that lacks its declared own
// Present grant. Satisfied absence (for example after the account crossed its
// quota before the grant write) is not issuance success; management-only
// operations were never confirmation-required and keep their result.
func (r *PeerSyncReceipt) requireGrantProof(result PeerSyncResult) PeerSyncResult {
	if result.Kind > PeerSyncResultConfirmed || !r.confirmRequired {
		return result
	}
	for connectionID := range r.requiredGrants {
		if _, proved := r.provedGrants[connectionID]; !proved {
			return peerSyncResult(PeerSyncResultSuperseded, nil)
		}
	}
	return result
}

func (c *peerSyncCoordinator) complete(r *PeerSyncReceipt, result PeerSyncResult) {
	for _, member := range r.members {
		delete(c.pending, member.obligation.ID)
		member.obligation.Target = PeerSyncTarget{}
		member.retired = false
		member.receipt = nil
	}
	r.members = nil
	r.result, r.terminal, r.sealed = result, true, true
	if r.stopTimer != nil {
		c.stops = append(c.stops, r.stopTimer)
		r.stopTimer = nil
	}
	if r.stopCancel != nil {
		c.stops = append(c.stops, r.stopCancel)
		r.stopCancel = nil
	}
	close(r.done)
}

// unlock unregisters callbacks only after releasing the observer mutex.
func (c *peerSyncCoordinator) unlock() {
	stops := c.stops
	c.stops = nil
	c.mu.Unlock()
	for _, stop := range stops {
		stop()
	}
}

// admitPeerSyncWrite reserves ownership before SQL, including no-effect writes.
// A nil receipt means an ordinary unscoped write, not a confirmation fallback.
func (d *DB) admitPeerSyncWrite(ctx context.Context) (*PeerSyncReceipt, error) {
	r, _ := ctx.Value(peerSyncScopeKey{}).(*PeerSyncReceipt)
	if r == nil {
		return nil, nil
	}
	c := &d.peerSync
	if r.owner != c {
		return nil, ErrPeerRuntimeSync
	}
	c.mu.Lock()
	defer c.unlock()
	if err := r.checkAdmissionLocked(ctx); err != nil {
		return nil, err
	}
	if r.pinned && (c.current == nil || c.current.generation != r.generation) {
		c.freeze(r, peerSyncResult(PeerSyncResultUnavailable, nil))
		return nil, r.result.Err
	}
	r.writer = true
	r.writerObserver, r.writerRequired = c.current, c.required
	r.confirmRequired = r.confirmRequired || r.writerRequired
	return r, nil
}

// checkAdmissionLocked applies the context, terminal and lifecycle refusals
// before a scoped writer may reserve ownership. Caller holds the coordinator
// mutex.
func (r *PeerSyncReceipt) checkAdmissionLocked(ctx context.Context) error {
	c := r.owner
	if err := ctx.Err(); err != nil && !r.terminal {
		c.freeze(r, peerSyncContextResult(err))
	}
	if r.terminal {
		if r.result.Err != nil {
			return r.result.Err
		}
		return ErrPeerRuntimeSync
	}
	if r.sealed || r.writer {
		return ErrPeerRuntimeSync
	}
	return nil
}

func (d *DB) finishPeerSyncWrite(r *PeerSyncReceipt) {
	if r == nil || r.owner != &d.peerSync {
		return
	}
	c := &d.peerSync
	c.mu.Lock()
	r.writer = false
	r.writerObserver, r.writerRequired = nil, false
	c.unlock()
}
