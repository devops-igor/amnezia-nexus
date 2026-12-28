package vpn

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Request-timeout regressions for shared viewer samples (#1056).
//
// The request that admits the first sample used to run the seed capture inline,
// outside its own timeout: a slow first capture held that request past its
// deadline while joiners waiting on the same in-flight creation were bounded.
// Every caller, the admitting request included, now waits under its request
// context (timeout or earlier deadline).

func TestSharedViewerInitialAcquisitionHonorsRequestTimeout(t *testing.T) {
	svc, _, _, _, _ := setupTestVPNService(t, setupTestDB(t))
	ctx := t.Context()
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 50 * time.Millisecond,
		BuildTimeout:   5 * time.Second,
	})

	// Hold Service.mu write-locked so the first seed capture blocks on its read
	// lock: the slow initial acquisition this regression is about.
	svc.mu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			svc.mu.Unlock()
		}
	}
	t.Cleanup(unlock)

	type outcome struct {
		status *Status
		meta   ViewerSampleMeta
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		st, meta, _, err := svc.SharedStatus(ctx)
		done <- outcome{st, meta, err}
	}()

	select {
	case got := <-done:
		if got.err == nil {
			t.Fatalf("shared status succeeded while the initial capture was blocked (status=%+v)", got.status)
		}
		if !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("initial acquisition error = %v, want request timeout (context deadline exceeded)", got.err)
		}
	case <-time.After(3 * time.Second):
		unlock()
		t.Fatal("SharedStatus outlived the request timeout during initial snapshot acquisition")
	}

	// Release the writer lock: the detached creation finishes and publishes the
	// sample the timed-out request could not wait for, without a second build.
	unlock()
	deadline := time.Now().Add(3 * time.Second)
	for {
		st, meta, _, err := svc.SharedStatus(ctx)
		if err == nil {
			if st == nil || meta.Version == 0 {
				t.Fatalf("published sample after slow first capture is missing: status=%v meta=%+v", st, meta)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sample never became available after the slow first capture: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 1 {
		t.Fatalf("status builds after one shared initial acquisition = %d, want 1", builds)
	}
}

func TestSharedViewerInitialAcquisitionHonorsEarlierRequestDeadline(t *testing.T) {
	svc, _, _, _, _ := setupTestVPNService(t, setupTestDB(t))
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 5 * time.Second,
		BuildTimeout:   5 * time.Second,
	})

	svc.mu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			svc.mu.Unlock()
		}
	}
	t.Cleanup(unlock)

	reqCtx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := svc.SharedStatus(reqCtx)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("initial acquisition error = %v, want the caller's deadline exceeded", err)
		}
	case <-time.After(3 * time.Second):
		unlock()
		t.Fatal("SharedStatus outlived the caller's request deadline during initial snapshot acquisition")
	}
}
