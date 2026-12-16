package handlers

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type closingFakeConn struct {
	closed atomic.Bool
}

func (c *closingFakeConn) Read([]byte) (int, error)         { return 0, errors.New("unused") }
func (c *closingFakeConn) Write([]byte) (int, error)        { return 0, errors.New("unused") }
func (c *closingFakeConn) Close() error                     { c.closed.Store(true); return nil }
func (c *closingFakeConn) LocalAddr() net.Addr              { return nil }
func (c *closingFakeConn) RemoteAddr() net.Addr             { return nil }
func (c *closingFakeConn) SetDeadline(time.Time) error      { return nil }
func (c *closingFakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *closingFakeConn) SetWriteDeadline(time.Time) error { return nil }

type scriptedScanDialer struct {
	mu    sync.Mutex
	calls []func() (net.Conn, error)
}

func (d *scriptedScanDialer) dial(string, string) (net.Conn, error) {
	d.mu.Lock()
	next := d.calls[0]
	d.calls = d.calls[1:]
	d.mu.Unlock()
	return next()
}

func waitForScanCondition(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestScanChannelOpenerTimeoutLeavesTransportUsable(t *testing.T) {
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	lateConn := &closingFakeConn{}
	secondConn := &closingFakeConn{}
	dialer := &scriptedScanDialer{calls: []func() (net.Conn, error){
		func() (net.Conn, error) {
			close(firstStarted)
			<-releaseFirst
			return lateConn, nil
		},
		func() (net.Conn, error) { return secondConn, nil },
	}}
	opener := newScanChannelOpener(dialer.dial)
	timeoutCtx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if conn, err := opener.dial(timeoutCtx, "tcp", "stalled:443"); conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed-out open returned conn=%v err=%v, want deadline exceeded", conn, err)
	}
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first channel open never started")
	}
	// The stalled open is still pending on the fake transport, yet the next
	// candidate's open completes independently.
	conn, err := opener.dial(t.Context(), "tcp", "healthy:443")
	if err != nil || conn != secondConn {
		t.Fatalf("next open failed while an earlier open was pending: conn=%v err=%v", conn, err)
	}
	close(releaseFirst)
	waitForScanCondition(t, "late channel to close", func() bool { return lateConn.closed.Load() })
	done := make(chan struct{})
	go func() { opener.wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("opener.wait did not return after pending open finished")
	}
	if !lateConn.closed.Load() {
		t.Fatal("channel that completed after its attempt gave up was not closed")
	}
}

func TestScanChannelOpenerBoundsPendingOpens(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var conns []*closingFakeConn
	call := func() (net.Conn, error) {
		conn := &closingFakeConn{}
		mu.Lock()
		conns = append(conns, conn)
		mu.Unlock()
		<-release
		return conn, nil
	}
	calls := make([]func() (net.Conn, error), maxPendingScanOpens)
	for i := range calls {
		calls[i] = call
	}
	opener := newScanChannelOpener((&scriptedScanDialer{calls: calls}).dial)
	for i := range maxPendingScanOpens {
		timeoutCtx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		_, err := opener.dial(timeoutCtx, "tcp", "stalled:443")
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("pending open %d: err=%v, want deadline exceeded", i, err)
		}
	}
	if conn, err := opener.dial(t.Context(), "tcp", "over-bound:443"); conn != nil || !errors.Is(err, errScanOpenLimit) {
		t.Fatalf("open beyond bound returned conn=%v err=%v, want errScanOpenLimit", conn, err)
	}
	close(release)
	done := make(chan struct{})
	go func() { opener.wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("opener.wait did not return after releasing pending opens")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(conns) != maxPendingScanOpens {
		t.Fatalf("started %d dials, want %d", len(conns), maxPendingScanOpens)
	}
	for i, conn := range conns {
		if !conn.closed.Load() {
			t.Fatalf("abandoned connection %d was not closed", i)
		}
	}
}
