package naive

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// caddyReadyTimeout bounds how long the integration tests wait for a real
	// caddy process to accept connections. It is deliberately far above the
	// observed startup time so a race-instrumented CI runner is not mistaken
	// for a startup failure.
	caddyReadyTimeout      = 25 * time.Second
	caddyReadyPollInterval = 50 * time.Millisecond
	caddyReadyDialTimeout  = 100 * time.Millisecond
	// caddyOutputLimit caps the captured combined stdout/stderr retained for
	// startup-failure diagnostics.
	caddyOutputLimit = 4096
)

// boundedTailBuffer retains at most max of the most recently written bytes so
// a misbehaving process cannot grow the captured diagnostics without bound.
// It is safe for concurrent writers.
type boundedTailBuffer struct {
	mu   sync.Mutex
	max  int
	data []byte
}

func (b *boundedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	combined := make([]byte, 0, len(b.data)+len(p))
	combined = append(combined, b.data...)
	combined = append(combined, p...)
	if len(combined) > b.max {
		combined = combined[len(combined)-b.max:]
	}
	b.data = combined
	return len(p), nil
}

func (b *boundedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.data)
}

// caddyProcess tracks a started caddy command, its bounded combined output and
// its exit status so readiness waits can fail fast when the process dies.
type caddyProcess struct {
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	output  *boundedTailBuffer
	exited  chan struct{}
	waitErr error
}

// startCaddyProcess starts caddy with its combined stdout/stderr captured into
// a bounded buffer and registers cleanup that cancels the context and waits
// for the process to exit. The returned exited channel closes after waitErr is
// set, so readers of waitErr that observed the close need no extra locking.
func startCaddyProcess(t *testing.T, caddyBin, caddyfilePath string) *caddyProcess {
	t.Helper()

	output := &boundedTailBuffer{max: caddyOutputLimit}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, caddyBin, "run", "--config", caddyfilePath, "--adapter", "caddyfile")
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start caddy: %v", err)
	}

	proc := &caddyProcess{
		cmd:    cmd,
		cancel: cancel,
		output: output,
		exited: make(chan struct{}),
	}
	go func() {
		proc.waitErr = cmd.Wait()
		close(proc.exited)
	}()

	t.Cleanup(func() {
		cancel()
		select {
		case <-proc.exited:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-proc.exited
		}
	})
	return proc
}

// exitFailure formats the startup failure caused by the process exiting
// before it accepted a connection. Callers must have observed exited closed.
func (p *caddyProcess) exitFailure(addr string) error {
	return fmt.Errorf("caddy exited before becoming ready on %s: %v; combined output: %q",
		addr, p.waitErr, p.output.String())
}

// waitForTCPReady polls addr until a TCP dial succeeds. It gives up early when
// proc (when non-nil) exits before readiness, and otherwise when timeout
// elapses. The returned error names the cause and includes the captured caddy
// output so a genuine startup failure is visible in the test log.
func waitForTCPReady(addr string, timeout, pollInterval, dialTimeout time.Duration, proc *caddyProcess) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		if proc != nil {
			select {
			case <-proc.exited:
				return proc.exitFailure(addr)
			default:
			}
		}

		conn, err := net.DialTimeout("tcp", addr, dialTimeout)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err

		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		sleep := pollInterval
		if sleep > remaining {
			sleep = remaining
		}
		if proc != nil {
			select {
			case <-proc.exited:
				return proc.exitFailure(addr)
			case <-time.After(sleep):
			}
		} else {
			time.Sleep(sleep)
		}
	}

	if proc != nil {
		if err := proc.exitFailureIfExited(addr); err != nil {
			return err
		}
	}
	return fmt.Errorf("caddy did not become ready on %s within %s (last dial error: %v); combined output: %q",
		addr, timeout, lastErr, outputOf(proc))
}

func outputOf(proc *caddyProcess) string {
	if proc == nil {
		return ""
	}
	return proc.output.String()
}

func (p *caddyProcess) exitFailureIfExited(addr string) error {
	select {
	case <-p.exited:
		return p.exitFailure(addr)
	default:
		return nil
	}
}

// TestWaitForTCPReady_ToleratesSlowStartup is the regression for the fixed ~2 s
// budget: the listener only starts accepting after a delay greater than that
// old budget, so the wait must tolerate it under the production timeout.
func TestWaitForTCPReady_ToleratesSlowStartup(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatalf("release reserved port: %v", err)
	}

	const slowStartDelay = 2200 * time.Millisecond
	bound := make(chan error, 1)
	go func() {
		time.Sleep(slowStartDelay)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			bound <- err
			return
		}
		bound <- nil
		defer ln.Close()
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	start := time.Now()
	if err := waitForTCPReady(addr, caddyReadyTimeout, caddyReadyPollInterval, caddyReadyDialTimeout, nil); err != nil {
		t.Fatalf("waitForTCPReady refused a listener starting after %s: %v", slowStartDelay, err)
	}
	if err := <-bound; err != nil {
		t.Fatalf("slow listener failed to bind: %v", err)
	}
	if elapsed := time.Since(start); elapsed < slowStartDelay {
		t.Fatalf("waitForTCPReady returned after %s, before the listener could accept", elapsed)
	}
}

func TestWaitForTCPReady_DeadlineExpires(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	start := time.Now()
	err = waitForTCPReady(addr, 250*time.Millisecond, 25*time.Millisecond, 100*time.Millisecond, nil)
	if err == nil {
		t.Fatal("expected timeout error for a port that never accepts")
	}
	if !strings.Contains(err.Error(), "did not become ready") {
		t.Fatalf("error %q does not name the readiness timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("deadline wait took %s for a 250ms timeout", elapsed)
	}
}

func TestWaitForTCPReady_FailsFastOnProcessExit(t *testing.T) {
	closedPort := func(t *testing.T) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve port: %v", err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}

	t.Run("already exited", func(t *testing.T) {
		addr := closedPort(t)
		output := &boundedTailBuffer{max: caddyOutputLimit}
		_, _ = output.Write([]byte("Error: loading initial config: tls certificate file missing"))
		proc := &caddyProcess{output: output, exited: make(chan struct{}), waitErr: errors.New("exit status 1")}
		close(proc.exited)

		start := time.Now()
		err := waitForTCPReady(addr, caddyReadyTimeout, caddyReadyPollInterval, caddyReadyDialTimeout, proc)
		if err == nil {
			t.Fatal("expected failure when caddy exited before readiness")
		}
		if !strings.Contains(err.Error(), "exit status 1") {
			t.Fatalf("error %q does not report the process exit status", err)
		}
		if !strings.Contains(err.Error(), "loading initial config") {
			t.Fatalf("error %q does not include captured caddy output", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("wait took %s after process exit; expected fail fast under the %s deadline", elapsed, caddyReadyTimeout)
		}
	})

	t.Run("exits during wait", func(t *testing.T) {
		addr := closedPort(t)
		output := &boundedTailBuffer{max: caddyOutputLimit}
		proc := &caddyProcess{output: output, exited: make(chan struct{})}
		go func() {
			time.Sleep(150 * time.Millisecond)
			_, _ = output.Write([]byte("listen tcp 127.0.0.1:0: bind: address already in use"))
			proc.waitErr = errors.New("exit status 1")
			close(proc.exited)
		}()

		start := time.Now()
		err := waitForTCPReady(addr, caddyReadyTimeout, caddyReadyPollInterval, caddyReadyDialTimeout, proc)
		if err == nil {
			t.Fatal("expected failure when caddy exited during the wait")
		}
		if !strings.Contains(err.Error(), "exit status 1") {
			t.Fatalf("error %q does not report the process exit status", err)
		}
		if !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("error %q does not include captured caddy output", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("wait took %s after mid-wait exit; expected fail fast under the %s deadline", elapsed, caddyReadyTimeout)
		}
	})
}

func TestBoundedTailBuffer_KeepsBoundedTail(t *testing.T) {
	b := &boundedTailBuffer{max: 8}
	if n, err := b.Write([]byte("0123456789")); err != nil || n != 10 {
		t.Fatalf("Write returned (%d, %v), want (10, nil)", n, err)
	}
	if got := b.String(); got != "23456789" {
		t.Fatalf("tail after first write = %q, want %q", got, "23456789")
	}
	if _, err := b.Write([]byte("ab")); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if got := b.String(); got != "456789ab" {
		t.Fatalf("tail after second write = %q, want %q", got, "456789ab")
	}
}
