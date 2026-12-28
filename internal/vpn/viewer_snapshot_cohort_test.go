package vpn

import (
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// Shared viewer cohort coherence across a completed administrative disconnect
// (#1056).
//
// One live session and its forwarder route are always retired together while
// Service.mu serializes lifecycle transitions. A shared status response that
// straddles that transition must therefore describe ONE coherent cohort: either
// the seeded session population with its paired routes, or the post-disconnect
// population (zero sessions, zero routes). Joining the seeded session count and
// table to a route inventory read after the disconnect fabricates a routing
// inconsistency and a CRITICAL health verdict for a routine completed action.

// newViewerCohortFixture returns a service with a real session manager, a real
// in-memory forwarder holding one registered route, real SQLite enrichment and
// one healthy paired session. The viewer clock drives only the sample window;
// disconnect and enrichment run against the real collaborators.
func newViewerCohortFixture(t *testing.T) (*Service, *viewerTestClock) {
	t.Helper()
	svc, _, _ := newTestHistoryService(t)
	svc.db = setupTestDB(t)
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         viewerSampleWindow,
		RequestTimeout: 2 * time.Second,
	})
	return svc, clock
}

// assertPairedCohort asserts that status describes one coherent, consistent
// session/route population of the given size.
func assertPairedCohort(t *testing.T, label string, status *Status, wantSessions, wantRoutes int) {
	t.Helper()
	if status == nil {
		t.Fatalf("%s: nil status", label)
	}
	rc := status.RoutingConsistency
	if status.ConnectedSessions != wantSessions {
		t.Fatalf("%s: connected sessions = %d, want %d", label, status.ConnectedSessions, wantSessions)
	}
	if rc.ActiveSessionsCount != wantSessions || rc.ActiveRoutesCount != wantRoutes {
		t.Fatalf("%s: routing consistency sessions/routes = %d/%d, want %d/%d",
			label, rc.ActiveSessionsCount, rc.ActiveRoutesCount, wantSessions, wantRoutes)
	}
	if !rc.IsConsistent || len(rc.SessionsWithoutRoute) != 0 || len(rc.RoutesWithoutSession) != 0 {
		t.Fatalf("%s: routing consistency reported a mismatch: %+v (status=%s: %s)",
			label, rc, status.HealthAssessment.Status, status.HealthAssessment.Summary)
	}
	if status.HealthAssessment.Status == HealthCritical {
		t.Fatalf("%s: health reported CRITICAL for a coherent cohort: %s",
			label, status.HealthAssessment.Summary)
	}
}

// assertVersionCoherentCohort pins the version rule: a response served under
// the seeded version must describe the seeded cohort, and a response served
// under a newer version must describe the post-transition cohort. It is the
// shape that makes both acceptable outcomes (coherent old 1/1 or new 0/0)
// explicit while still refusing the mixed 1/0 status.
func assertVersionCoherentCohort(t *testing.T, label string, status *Status, meta, seedMeta ViewerSampleMeta) {
	t.Helper()
	if meta.Version < seedMeta.Version {
		t.Fatalf("%s: sample version went backwards: %d < %d", label, meta.Version, seedMeta.Version)
	}
	if meta.Version == seedMeta.Version {
		assertPairedCohort(t, label+": seeded version must describe the seeded cohort", status, 1, 1)
		return
	}
	assertPairedCohort(t, label+": new version must describe the post-transition cohort", status, 0, 0)
}

// assertStatusTableParity asserts that the sessions table is served from the
// same version and population as the status count, so snapshot age can never
// hide a count/table disagreement.
func assertStatusTableParity(t *testing.T, label string, svc *Service, status *Status, meta ViewerSampleMeta) {
	t.Helper()
	rows, tableMeta, err := svc.SharedSessions(t.Context())
	if err != nil {
		t.Fatalf("%s: SharedSessions: %v", label, err)
	}
	if tableMeta.Version != meta.Version {
		t.Fatalf("%s: table version = %d, want status version %d", label, tableMeta.Version, meta.Version)
	}
	if len(rows) != status.ConnectedSessions {
		t.Fatalf("%s: table rows = %d, status count = %d", label, len(rows), status.ConnectedSessions)
	}
	if status.RoutingConsistency.ActiveSessionsCount != len(rows) {
		t.Fatalf("%s: routing sessions = %d, table rows = %d",
			label, status.RoutingConsistency.ActiveSessionsCount, len(rows))
	}
}

func TestSharedViewerCohortStaysCoherentAcrossCompletedDisconnect(t *testing.T) {
	t.Run("sessions_first_same_window", func(t *testing.T) {
		svc, _ := newViewerCohortFixture(t)
		ctx := t.Context()

		direct, err := svc.GetStatus(ctx)
		if err != nil {
			t.Fatalf("direct GetStatus before disconnect: %v", err)
		}
		assertPairedCohort(t, "direct status before disconnect", direct, 1, 1)

		rows, seedMeta, err := svc.SharedSessions(ctx)
		if err != nil {
			t.Fatalf("SharedSessions seed: %v", err)
		}
		if len(rows) != 1 || seedMeta.Version == 0 {
			t.Fatalf("sessions seed = %d rows, version %d; want 1 row and a published version",
				len(rows), seedMeta.Version)
		}

		// A normal completed administrative disconnect retires session and route.
		if err := svc.DisconnectSession(ctx, rows[0].ID); err != nil {
			t.Fatalf("completed DisconnectSession: %v", err)
		}
		directAfter, err := svc.GetStatus(ctx)
		if err != nil {
			t.Fatalf("direct GetStatus after disconnect: %v", err)
		}
		assertPairedCohort(t, "direct status after disconnect", directAfter, 0, 0)

		// Same sample window: the seeded sessions-only observation must not be
		// joined to the post-disconnect route inventory.
		status, meta, _, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("SharedStatus in the seeded window: %v", err)
		}
		assertVersionCoherentCohort(t, "sessions-first same window after disconnect", status, meta, seedMeta)
		assertStatusTableParity(t, "sessions-first same window after disconnect", svc, status, meta)
	})

	t.Run("healthy_same_window_control", func(t *testing.T) {
		svc, _ := newViewerCohortFixture(t)
		ctx := t.Context()

		rows, seedMeta, err := svc.SharedSessions(ctx)
		if err != nil || len(rows) != 1 {
			t.Fatalf("SharedSessions seed = %d rows, err %v; want 1 row", len(rows), err)
		}
		status, meta, _, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		if meta.Version != seedMeta.Version {
			t.Fatalf("healthy same-window status version = %d, want shared %d", meta.Version, seedMeta.Version)
		}
		assertPairedCohort(t, "healthy same-window status", status, 1, 1)
		assertStatusTableParity(t, "healthy same-window control", svc, status, meta)

		repeat, repeatMeta, _, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("repeated SharedStatus: %v", err)
		}
		if repeatMeta.Version != meta.Version {
			t.Fatalf("repeated healthy status version = %d, want cached %d", repeatMeta.Version, meta.Version)
		}
		assertPairedCohort(t, "repeated healthy same-window status", repeat, 1, 1)
	})

	t.Run("status_first_same_window", func(t *testing.T) {
		svc, _ := newViewerCohortFixture(t)
		ctx := t.Context()

		status, meta, _, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("SharedStatus before disconnect: %v", err)
		}
		assertPairedCohort(t, "status-first status before disconnect", status, 1, 1)
		rows, sessionMeta, err := svc.SharedSessions(ctx)
		if err != nil || len(rows) != 1 {
			t.Fatalf("status-first sessions = %d rows, err %v; want 1 row", len(rows), err)
		}
		if sessionMeta.Version != meta.Version {
			t.Fatalf("status-first table version = %d, want shared %d", sessionMeta.Version, meta.Version)
		}

		if err := svc.DisconnectSession(ctx, rows[0].ID); err != nil {
			t.Fatalf("completed DisconnectSession: %v", err)
		}
		directAfter, err := svc.GetStatus(ctx)
		if err != nil {
			t.Fatalf("direct GetStatus after disconnect: %v", err)
		}
		assertPairedCohort(t, "direct status after disconnect", directAfter, 0, 0)

		statusAfter, metaAfter, _, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("SharedStatus after disconnect: %v", err)
		}
		assertVersionCoherentCohort(t, "status-first same window after disconnect", statusAfter, metaAfter, meta)
		assertStatusTableParity(t, "status-first same window after disconnect", svc, statusAfter, metaAfter)
	})

	t.Run("sessions_first_next_window", func(t *testing.T) {
		svc, clock := newViewerCohortFixture(t)
		ctx := t.Context()

		rows, seedMeta, err := svc.SharedSessions(ctx)
		if err != nil || len(rows) != 1 {
			t.Fatalf("SharedSessions seed = %d rows, err %v; want 1 row", len(rows), err)
		}
		if err := svc.DisconnectSession(ctx, rows[0].ID); err != nil {
			t.Fatalf("completed DisconnectSession: %v", err)
		}

		clock.Advance(viewerSampleWindow + time.Millisecond)
		status, meta, _, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("SharedStatus in the next window: %v", err)
		}
		if meta.Version <= seedMeta.Version {
			t.Fatalf("next-window status version = %d, want fresh > %d", meta.Version, seedMeta.Version)
		}
		assertPairedCohort(t, "next-window status after disconnect", status, 0, 0)
		assertStatusTableParity(t, "next-window sessions-first control", svc, status, meta)
	})

	t.Run("admission_after_sessions_only_seed", func(t *testing.T) {
		svc, _ := newViewerCohortFixture(t)
		ctx := t.Context()

		// Start from an empty population, seed a sessions-only sample, then
		// admit a real session and its route inside the same window. The
		// reverse transition must be equally coherent (no routes without a
		// session, and never a zero-session count beside the new route).
		live := svc.sessionMgr.ListActiveSessionsSnapshot()
		if len(live) != 1 {
			t.Fatalf("fixture live sessions = %d, want 1", len(live))
		}
		if err := svc.DisconnectSession(ctx, live[0].ID); err != nil {
			t.Fatalf("fixture disconnect: %v", err)
		}
		rows, seedMeta, err := svc.SharedSessions(ctx)
		if err != nil || len(rows) != 0 {
			t.Fatalf("empty seed sessions = %d rows, err %v; want 0 rows", len(rows), err)
		}

		admitted, err := svc.sessionMgr.CreateSession(ctx, "user", "peer-admitted", "10.100.0.3", 1, "client")
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		svc.forwarder.RegisterSessionWithReturnPath(admitted.ID, "conn-admitted",
			admitted.PeerPublicKey, admitted.AssignedIP, 1,
			forwarder.NewReturnPath(func(_, _ string, p []byte) (int, error) { return len(p), nil }))

		status, meta, _, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("SharedStatus after admission: %v", err)
		}
		if meta.Version <= seedMeta.Version {
			t.Fatalf("post-admission status version = %d, want fresh > %d", meta.Version, seedMeta.Version)
		}
		assertPairedCohort(t, "post-admission status", status, 1, 1)
		assertStatusTableParity(t, "post-admission sessions table", svc, status, meta)
	})
}
