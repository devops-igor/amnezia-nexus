package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// ErrSessionGateRetired reports that a session gate's transport can no longer
// be reused: a previous channel's peer teardown was not verified within the
// bounded retirement grace, so the connection must be closed and replaced.
var ErrSessionGateRetired = errors.New("ssh session gate transport retired")

// SessionGate bounds how many session channels one SSH connection may hold at
// once. Capacity is tracked against one connection generation:
// reusable (a token is free) -> opening/owned (token checked out) -> retiring
// (caller gone, peer teardown pending) -> reusable (peer confirmed teardown and
// the token returned) or retired (retirement unverified; the token is never
// returned and the connection owner replaces the transport).
type SessionGate struct {
	tokens      chan struct{}
	retired     chan struct{}
	retiredOnce sync.Once
	watchOnce   sync.Once
	connClosed  chan struct{}
}

// NewSessionGate creates a gate that admits at most limit simultaneous
// sessions. The limit is clamped to at least one.
func NewSessionGate(limit int) *SessionGate {
	if limit < 1 {
		limit = 1
	}
	gate := &SessionGate{
		tokens:     make(chan struct{}, limit),
		retired:    make(chan struct{}),
		connClosed: make(chan struct{}),
	}
	for range limit {
		gate.tokens <- struct{}{}
	}
	return gate
}

// Retired reports whether this gate's transport generation is no longer
// reusable.
func (g *SessionGate) Retired() bool {
	select {
	case <-g.retired:
		return true
	default:
		return false
	}
}

// Retire permanently retires this gate's connection generation. The owner
// must close the transport; the token is never returned for reuse.
func (g *SessionGate) Retire() {
	g.markRetired()
}

func (g *SessionGate) markRetired() {
	g.retiredOnce.Do(func() { close(g.retired) })
}

func (g *SessionGate) beginWatch(client *gossh.Client) {
	g.watchOnce.Do(func() {
		go func() {
			_ = client.Wait()
			g.markRetired()
			close(g.connClosed)
		}()
	})
}

func (g *SessionGate) connectionAlive() bool {
	select {
	case <-g.connClosed:
		return false
	default:
		return true
	}
}

func (g *SessionGate) releaseToken() {
	select {
	case <-g.retired:
		return
	default:
		g.tokens <- struct{}{}
	}
}

// PreparedSession is an accepted session channel owned by a SessionGate. Run
// executes the command admission opened it for; an unused prepared session
// must be closed through CloseUnused.
type PreparedSession struct {
	gate    *SessionGate
	client  *gossh.Client
	session *gossh.Session
	used    bool
	mu      sync.Mutex
}

type sessionOpenResult struct {
	session *gossh.Session
	err     error
}

// Run executes one command on the already-opened session while the gate token
// remains held until peer-confirmed channel teardown. Cancellation transfers
// the slot to bounded retirement instead of returning it to the token pool.
func (g *SessionGate) Run(ctx context.Context, client *gossh.Client, cmd string, stdin io.Reader) (stdout string, stderr string, exitCode int, err error) {
	if g == nil {
		return RunSession(ctx, client, cmd, stdin)
	}
	prepared, err := g.Open(ctx, client)
	if err != nil {
		return "", "", -1, err
	}
	return prepared.Run(ctx, cmd, stdin)
}

// Open acquires the lane token for this connection generation and opens one
// session channel. An explicit channel-open rejection proves no channel was
// allocated, so the token returns immediately. Cancellation after the open was
// issued transfers the token and any late channel to retirement.
func (g *SessionGate) Open(ctx context.Context, client *gossh.Client) (*PreparedSession, error) {
	if g == nil || client == nil {
		return nil, ErrNotConnected
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.beginWatch(client)
	if err := g.acquireToken(ctx); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		g.releaseToken()
		return nil, err
	}
	if g.Retired() {
		return nil, ErrSessionGateRetired
	}
	return g.openPreparedSession(ctx, client)
}

func (g *SessionGate) acquireToken(ctx context.Context) error {
	select {
	case <-g.retired:
		return ErrSessionGateRetired
	case <-ctx.Done():
		return ctx.Err()
	case <-g.tokens:
		return nil
	}
}

func (g *SessionGate) openPreparedSession(ctx context.Context, client *gossh.Client) (*PreparedSession, error) {
	opened := make(chan sessionOpenResult, 1)
	go func() {
		session, err := client.NewSession()
		opened <- sessionOpenResult{session: session, err: err}
	}()
	select {
	case result := <-opened:
		return g.finishOpen(client, result)
	case <-ctx.Done():
		select {
		case result := <-opened:
			return g.finishOpen(client, result)
		default:
		}
		go g.retireLateOpen(opened)
		return nil, ctx.Err()
	}
}

func (g *SessionGate) finishOpen(client *gossh.Client, result sessionOpenResult) (*PreparedSession, error) {
	if result.err != nil {
		if !affirmativeChannelOpenRefusal(result.err) {
			// The peer never proved no channel was allocated: the transport
			// may have died with the OPEN in flight. Retire this generation so
			// the owner replaces it instead of reusing unverified capacity.
			g.markRetired()
			return nil, fmt.Errorf("%w: failed to open SSH session: %w", ErrSessionGateRetired, result.err)
		}
		g.releaseToken()
		if isSessionCapacityRefusal(result.err) {
			return nil, fmt.Errorf("%w: %w", ErrSessionUnavailable, result.err)
		}
		return nil, fmt.Errorf("failed to open SSH session: %w", result.err)
	}
	return &PreparedSession{gate: g, client: client, session: result.session}, nil
}

// retireLateOpen owns a channel open whose caller stopped waiting. A late
// explicit refusal proves no channel was allocated and returns the token. A
// late accepted session is closed, but because gossh exposes no peer-close
// acknowledgement for an unstarted session its teardown cannot be verified:
// the generation is retired rather than returning an unconfirmed slot. An
// open error that is not an explicit refusal (for example the transport loss
// that unblocks a queued OPEN) also leaves the allocation unknown, so that
// generation is retired without returning capacity.
func (g *SessionGate) retireLateOpen(opened <-chan sessionOpenResult) {
	timer := time.NewTimer(abandonedSessionRetireGrace + abandonedSessionCloseGrace)
	defer timer.Stop()
	select {
	case result := <-opened:
		if result.err != nil {
			if affirmativeChannelOpenRefusal(result.err) {
				g.releaseToken()
				return
			}
			g.markRetired()
			return
		}
		if result.session != nil {
			go func() { _ = result.session.Close() }()
		}
		g.markRetired()
	case <-timer.C:
		g.markRetired()
		go func() {
			if result := <-opened; result.session != nil {
				_ = result.session.Close()
			}
		}()
	}
}

// CloseUnused retires an admitted session that was never given a command.
// Without a started command there is no peer-close acknowledgement to observe,
// so the generation is retired; the owner closes the transport at the bound.
func (p *PreparedSession) CloseUnused() {
	if p == nil {
		return
	}
	p.mu.Lock()
	used := p.used
	p.used = true
	p.mu.Unlock()
	if used {
		return
	}
	go func() { _ = p.session.Close() }()
	if p.gate != nil {
		p.gate.markRetired()
	}
}

// Run executes cmd on the prepared session. The token is returned only after
// the peer confirmed channel teardown (Wait returned while the connection was
// still alive). Any failure to establish that proof retires the generation.
func (p *PreparedSession) Run(ctx context.Context, cmd string, stdin io.Reader) (stdout string, stderr string, exitCode int, err error) {
	session, gate, err := p.claim()
	if err != nil {
		return "", "", -1, err
	}
	var stdoutBuf SafeBuffer
	var stderrBuf SafeBuffer
	attachSessionIO(session, stdin, &stdoutBuf, &stderrBuf)

	startCh := make(chan error, 1)
	go func() { startCh <- session.Start(cmd) }()
	startErr, dispatched := awaitResult(ctx, startCh)
	if !dispatched {
		go p.retireUnacknowledged(session, startCh)
		return "", "", -1, abandonedCommandResult(ctx.Err())
	}
	if startErr != nil {
		return "", "", -1, p.startFailure(session, gate, startErr)
	}

	runCh := make(chan error, 1)
	go func() { runCh <- session.Wait() }()
	runErr, settled := awaitResult(ctx, runCh)
	if !settled {
		go p.retireStartedWithWait(session, runCh)
		return "", "", -1, abandonedCommandResult(ctx.Err())
	}
	p.finishNormal(session, gate, runErr)
	code, err := classifyRunFailure(runErr)
	return strings.TrimSpace(stdoutBuf.String()), strings.TrimSpace(stderrBuf.String()), code, err
}

func (p *PreparedSession) claim() (*gossh.Session, *SessionGate, error) {
	if p == nil {
		return nil, nil, ErrNotConnected
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used || p.session == nil || p.gate == nil {
		return nil, nil, ErrNotConnected
	}
	p.used = true
	return p.session, p.gate, nil
}

func attachSessionIO(session *gossh.Session, stdin io.Reader, stdout, stderr io.Writer) {
	session.Stdout = stdout
	session.Stderr = stderr
	if stdin == nil {
		return
	}
	val := reflect.ValueOf(stdin)
	if val.Kind() != reflect.Ptr || !val.IsNil() {
		session.Stdin = stdin
	}
}

func (p *PreparedSession) startFailure(session *gossh.Session, gate *SessionGate, startErr error) error {
	// The channel exists even when the peer refused exec; without a started
	// command no peer-close acknowledgement can be observed.
	go session.Close()
	gate.markRetired()
	if commandRejected(startErr) {
		return fmt.Errorf("failed to start command: %w", startErr)
	}
	return commandOutcomeUnknownError(startErr)
}

func (p *PreparedSession) finishNormal(session *gossh.Session, gate *SessionGate, waitErr error) {
	go func() { _ = session.Close() }()
	if gate.connectionAlive() && terminalStatusObserved(waitErr) {
		gate.releaseToken()
		return
	}
	gate.markRetired()
}

// terminalStatusObserved distinguishes a peer-reported terminal command
// result from a channel that merely closed: x/crypto's ExitMissingError (or
// any other Wait error) carries no exit status and is not proof the peer
// finished accounting for the session.
func terminalStatusObserved(waitErr error) bool {
	if waitErr == nil {
		return true
	}
	var exitErr *gossh.ExitError
	return errors.As(waitErr, &exitErr)
}

// retireUnacknowledged owns a session whose Start request was still being
// written when the caller gave up. A settled refusal leaves no command and is
// retired without confirming teardown; an accepted start gets the started
// command's terminal retirement; a still-unsettled probe leaves the slot
// retired at the bound.
func (p *PreparedSession) retireUnacknowledged(session *gossh.Session, startCh <-chan error) {
	deadline := time.Now().Add(abandonedSessionRetireGrace + abandonedSessionCloseGrace)
	startErr, settled := awaitStartOutcome(startCh, abandonedSessionRetireGrace)
	if !settled {
		go session.Close()
		remaining := time.Until(deadline)
		if remaining > 0 {
			startErr, settled = awaitStartOutcome(startCh, remaining)
		}
		if settled && startErr == nil {
			startedWait := make(chan error, 1)
			go func() { startedWait <- session.Wait() }()
			p.retireStartedUntil(session, startedWait, deadline)
			return
		}
		p.gate.markRetired()
		return
	}
	if startErr != nil {
		go session.Close()
		p.gate.markRetired()
		return
	}
	startedWait := make(chan error, 1)
	go func() { startedWait <- session.Wait() }()
	p.retireStartedUntil(session, startedWait, deadline)
}

// retireStartedWithWait waits for peer-confirmed terminal teardown of a
// started command. Wait returning with a reported terminal status while the
// connection is alive is the peer's acknowledgement; a timer, a local CLOSE
// write, Wait unblocked by transport loss, or a channel close without a
// terminal status is not, and retires the generation instead.
func (p *PreparedSession) retireStartedWithWait(session *gossh.Session, wait <-chan error) {
	p.retireStartedUntil(session, wait, time.Now().Add(abandonedSessionRetireGrace+abandonedSessionCloseGrace))
}

func (p *PreparedSession) retireStartedUntil(session *gossh.Session, wait <-chan error, deadline time.Time) {
	go func() { _ = session.Signal(gossh.SIGKILL) }()
	retireEnd := time.Now().Add(abandonedSessionRetireGrace)
	if retireEnd.After(deadline) {
		retireEnd = deadline
	}
	if retireEnd.After(time.Now()) {
		retireTimer := time.NewTimer(time.Until(retireEnd))
		select {
		case waitErr := <-wait:
			retireTimer.Stop()
			p.finishConfirmedRetirement(waitErr)
			return
		case <-retireTimer.C:
		}
	}
	go func() { _ = session.Close() }()
	if remaining := time.Until(deadline); remaining > 0 {
		closeTimer := time.NewTimer(remaining)
		select {
		case waitErr := <-wait:
			closeTimer.Stop()
			p.finishConfirmedRetirement(waitErr)
			return
		case <-closeTimer.C:
		}
	}
	select {
	case waitErr := <-wait:
		p.finishConfirmedRetirement(waitErr)
	default:
		p.gate.markRetired()
	}
}

func (p *PreparedSession) finishConfirmedRetirement(waitErr error) {
	if p.gate.connectionAlive() && terminalStatusObserved(waitErr) {
		p.gate.releaseToken()
		return
	}
	p.gate.markRetired()
}
