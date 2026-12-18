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

func TestHostCapabilityTrackerFenceTransportGeneration(t *testing.T) {
	observedAt := time.Now().UTC()
	observed := buildHostCapabilityReport(EngineProfileLegacy, HostCapabilityObservation{
		PythonProbe:       capabilityPythonProbeOK,
		NativeChainAPI:    true,
		NativeTLS13X25519: capabilityCLIGroupOffered,
		OffersHybridGroup: capabilityCLIGroupOffered,
	}, nil, observedAt)
	newObservedTracker := func(generation string) *HostCapabilityTracker {
		return &HostCapabilityTracker{
			configuredProfile: EngineProfileLegacy,
			observedAt:        observedAt,
			generation:        generation,
			report:            observed,
		}
	}

	var nilTracker *HostCapabilityTracker
	nilTracker.FenceTransportGeneration("gen-2")

	same := newObservedTracker("gen-1")
	same.FenceTransportGeneration("")
	same.FenceTransportGeneration("gen-1")
	if snap := same.Snapshot(); snap.Status != HostCapabilityStatusObserved ||
		snap.ConfiguredState != ProfileAvailabilityMeasurable ||
		snap.Python3 == nil || snap.Reason != "" {
		t.Fatalf("same-generation snapshot = %+v, want the observed positive unchanged", snap)
	}

	changed := newObservedTracker("gen-1")
	changed.FenceTransportGeneration("gen-2")
	snap := changed.Snapshot()
	if snap.Status != HostCapabilityStatusUnknown ||
		snap.Reason != CapabilityReasonTransportGenerationChanged ||
		snap.ConfiguredState != ProfileAvailabilityUnknown ||
		snap.Python3 != nil || snap.CLIOpenSSL != nil || snap.ChainMechanism != "" {
		t.Fatalf("changed-generation snapshot = %+v, want unknown %s with observed facts withheld",
			snap, CapabilityReasonTransportGenerationChanged)
	}
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		if got := snap.Availability[profile]; got.State != ProfileAvailabilityUnknown ||
			got.Reason != CapabilityReasonTransportGenerationChanged {
			t.Fatalf("%s availability = %+v, want unknown %s", profile, got, CapabilityReasonTransportGenerationChanged)
		}
	}

	unknown := &HostCapabilityTracker{
		configuredProfile: EngineProfileLegacy,
		observedAt:        observedAt,
		generation:        "gen-1",
		report:            unknownHostCapabilityReport(EngineProfileLegacy, CapabilityReasonObservationTimeout, observedAt),
	}
	unknown.FenceTransportGeneration("gen-2")
	if snap := unknown.Snapshot(); snap.Status != HostCapabilityStatusUnknown ||
		snap.Reason != CapabilityReasonObservationTimeout {
		t.Fatalf("unknown snapshot = %+v, want the existing observation_timeout preserved", snap)
	}
}
