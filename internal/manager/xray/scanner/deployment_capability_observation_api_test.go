package scanner

import (
	"context"
	"testing"
	"time"
)

func TestCapabilityBeginObservationAPI(t *testing.T) {
	if got := capabilityObservationBound(30 * time.Second); got != hostCapabilityObservationMaxTimeout {
		t.Fatalf("bound(30s) = %s, want %s", got, hostCapabilityObservationMaxTimeout)
	}
	if tracker := BeginHostCapabilityObservation(t.Context(), EngineProfileLegacy, time.Second, nil); tracker != nil {
		t.Fatalf("nil probe tracker = %+v, want nil", tracker)
	}
	var nilTracker *HostCapabilityTracker
	if snap := nilTracker.Snapshot(); snap != nil {
		t.Fatalf("nil tracker snapshot = %+v, want nil", snap)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
		t.Error("a canceled observation must not execute the capability command")
		return "", "", 0, nil
	})
	tracker := BeginHostCapabilityObservation(ctx, "", time.Second, probe)
	if tracker == nil {
		t.Fatal("canceled observation returned no tracker")
	}
	snap := tracker.Snapshot()
	if snap == nil || snap.Status != HostCapabilityStatusUnknown || snap.Reason != CapabilityReasonObservationCanceled {
		t.Fatalf("canceled tracker snapshot = %+v, want unknown observation_canceled", snap)
	}
	if snap.ConfiguredProfile != EngineProfileLegacy {
		t.Fatalf("configured profile = %q, want the normalized default legacy profile", snap.ConfiguredProfile)
	}
}
