package database

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestPeerSyncObserverIsolationAndExactEvidence(t *testing.T) {
	t.Parallel()
	d := new(DB)
	o := receiptObserver(t, d)
	ctxA, a := d.BeginPeerRuntimeChange(t.Context())
	defer a.Release()
	ctxB, b := d.BeginPeerRuntimeChange(t.Context())
	defer b.Release()
	idsA := receiptBind(t, d, ctxA, 1, receiptTarget("a"))
	idsB := receiptBind(t, d, ctxB, 2, receiptTarget("b"))
	if got := o.Snapshot(10); len(got) != 0 {
		t.Fatal("unready visible")
	}
	d.publishPeerSyncTargets(idsA)
	d.publishPeerSyncTargets(idsB)
	if got := o.Snapshot(1); len(got) != 1 || got[0].ID != idsA[0] {
		t.Fatalf("coverage: %v", got)
	}
	members := o.Snapshot(2)
	members[0].Target.UserID = "changed copy"
	if o.Snapshot(2)[0].Target.UserID != "user" {
		t.Fatal("snapshot aliases member")
	}
	m := members[1]
	for _, bad := range []PeerSyncSettlement{
		{ID: m.ID, Revision: m.Revision + 1, Generation: m.Generation, Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}},
		{ID: m.ID, Revision: m.Revision, Generation: m.Generation + 1, Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}},
		{ID: m.ID + 1, Revision: m.Revision, Generation: m.Generation, Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}},
		{ID: m.ID, Revision: m.Revision, Generation: m.Generation, Result: PeerSyncResult{Kind: PeerSyncResultNoEffect}},
	} {
		o.Settle([]PeerSyncSettlement{bad})
	}
	if len(o.Snapshot(2)) != 2 {
		t.Fatal("inexact evidence accepted")
	}
	if err := a.Seal(); err != nil {
		t.Fatal(err)
	}
	if err := b.Seal(); err != nil {
		t.Fatal(err)
	}
	o.Settle([]PeerSyncSettlement{
		{ID: members[0].ID, Revision: 1, Generation: o.Generation(), Result: PeerSyncResult{Kind: PeerSyncResultRefused}},
		{ID: m.ID, Revision: 2, Generation: o.Generation(), Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}},
	})
	receiptWant(t, a, PeerSyncResultRefused)
	receiptWant(t, b, PeerSyncResultConfirmed)
	d.supersedePeerSyncTargets(func(PeerSyncTarget) bool { return true })
	o.Retire()
	receiptWant(t, a, PeerSyncResultRefused)
	receiptWant(t, b, PeerSyncResultConfirmed)
}

func TestPeerSyncObserverRetirementProofStaysWithCoveredMember(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*PeerSyncTarget, *uint64)
		want PeerSyncResultKind
	}{
		{"exact", func(*PeerSyncTarget, *uint64) {}, PeerSyncResultConfirmed},
		{"later revision", func(_ *PeerSyncTarget, rev *uint64) { *rev = 2 }, PeerSyncResultFailed},
		{"same key different connection", func(t *PeerSyncTarget, _ *uint64) { t.ConnectionID = "successor" }, PeerSyncResultFailed},
		{"same key different principal", func(t *PeerSyncTarget, _ *uint64) { t.UserID = "other" }, PeerSyncResultFailed},
		{"same key different address", func(t *PeerSyncTarget, _ *uint64) { t.AssignedIP = "192.0.2.2" }, PeerSyncResultFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := new(DB)
			o := receiptObserver(t, d)
			defer o.Retire()
			ctx, r := d.BeginPeerRuntimeChange(t.Context())
			defer r.Release()
			proved := receiptTarget("predecessor")
			proved.Kind = PeerSyncEffectAbsent
			target, rev := proved, uint64(1)
			tc.edit(&target, &rev)
			ids := receiptBind(t, d, ctx, rev, target)
			m := d.peerSync.pending[ids[0]]
			o.RetainRetirements(1, map[PeerSyncTarget]struct{}{proved: {}})
			o.RetainRetirements(1, map[PeerSyncTarget]struct{}{receiptTarget("unrelated"): {}})
			if err := r.Seal(); err != nil {
				t.Fatal(err)
			}
			result := PeerSyncSettlement{ID: ids[0], Revision: rev, Generation: o.Generation(),
				Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}, UseRetainedRetirement: true}
			o.Settle([]PeerSyncSettlement{result})
			if len(o.Snapshot(2)) != 0 {
				t.Fatal("nonterminal proof exposed an unready member")
			}
			if _, terminal := r.Result(); terminal {
				t.Fatal("nonterminal proof completed an unready member")
			}
			d.publishPeerSyncTargets(ids)
			o.Settle([]PeerSyncSettlement{result})
			receiptWant(t, r, tc.want)
			if m.retired || len(o.Snapshot(2)) != 0 {
				t.Fatal("retirement proof outlived settlement")
			}
		})
	}
}

func TestPeerSyncObserverRequiredAndGeneration(t *testing.T) {
	t.Parallel()
	for _, required := range []bool{false, true} {
		name := "legacy"
		if required {
			name = "required"
		}
		t.Run(name, func(t *testing.T) {
			d := new(DB)
			if required {
				d.RequirePeerRuntimeSync()
			}
			ctx, r := d.BeginPeerRuntimeChange(t.Context())
			defer r.Release()
			d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("a")))
			if err := r.Seal(); err != nil {
				t.Fatal(err)
			}
			kind := PeerSyncResultNoEffect
			if required {
				kind = PeerSyncResultUnavailable
			}
			receiptWant(t, r, kind)
			_, empty := d.BeginPeerRuntimeChange(t.Context())
			defer empty.Release()
			if err := empty.Await(t.Context()); err != nil {
				t.Fatal(err)
			}
			receiptWant(t, empty, PeerSyncResultNoEffect)
		})
	}
	d := new(DB)
	old := receiptObserver(t, d)
	if _, err := d.AttachPeerRuntimeSync(func() bool { return true }); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("second observer")
	}
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	ids := receiptBind(t, d, ctx, 1, receiptTarget("old"))
	old.Retire()
	receiptWant(t, r, PeerSyncResultStopped)
	fresh := receiptObserver(t, d)
	if fresh.Generation() <= old.Generation() {
		t.Fatal("generation reused")
	}
	ctx, next := d.BeginPeerRuntimeChange(t.Context())
	defer next.Release()
	d.publishPeerSyncTargets(receiptBind(t, d, ctx, 2, receiptTarget("next")))
	m := fresh.Snapshot(2)[0]
	old.Settle([]PeerSyncSettlement{{ID: m.ID, Revision: m.Revision, Generation: m.Generation, Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}}})
	old.Retire()
	d.publishPeerSyncTargets(ids)
	if len(fresh.Snapshot(2)) != 1 {
		t.Fatal("stale observer affected fresh generation")
	}
	if err := next.Seal(); err != nil {
		t.Fatal(err)
	}
	receiptSettle(fresh, 2, PeerSyncResultConfirmed)
	receiptWant(t, next, PeerSyncResultConfirmed)
}

func TestPeerSyncObserverSupersessionAndPinnedAdmission(t *testing.T) {
	t.Parallel()
	d := new(DB)
	o := receiptObserver(t, d)
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("a"), receiptTarget("sibling")))
	d.supersedePeerSyncTargets(func(target PeerSyncTarget) bool {
		// Calling a coordinator read proves predicates do not execute under O.
		_ = o.Snapshot(1)
		return target.ConnectionID == "a"
	})
	receiptSettle(o, 1, PeerSyncResultConfirmed)
	o.Retire()
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	receiptWant(t, r, PeerSyncResultSuperseded)
	fresh := receiptObserver(t, d)
	ctx, proved := d.BeginPeerRuntimeChange(t.Context())
	defer proved.Release()
	d.publishPeerSyncTargets(receiptBind(t, d, ctx, 2, receiptTarget("proved")))
	receiptSettle(fresh, 2, PeerSyncResultConfirmed)
	fresh.Retire()
	if _, ok := proved.Result(); ok {
		t.Fatal("open proof finalized on retire")
	}
	if _, err := d.admitPeerSyncWrite(ctx); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("retired generation admitted")
	}
	receiptWant(t, proved, PeerSyncResultUnavailable)
}

func TestPeerSyncObserverDispatchScopeAndReadiness(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		event   PeerRevokeEvent
		blocked int
	}{
		{"connection", PeerRevokeEvent{Kind: PeerRevokeConnection, PortalScope: true, ClientID: "public-a"}, 1},
		{"remote", PeerRevokeEvent{Kind: PeerRevokeConnection, ClientID: "public-a"}, 0},
		{"captured", PeerRevokeEvent{Kind: PeerRevokeUser, UserID: "user", PortalPeers: []string{"public-a"}}, 1},
		{"user", PeerRevokeEvent{Kind: PeerRevokeUser, UserID: "user"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := new(DB)
			var kicks atomic.Int32
			o, err := d.AttachPeerRuntimeSync(func() bool {
				kicks.Add(1)
				// Reentrant observer read must never deadlock the kick.
				d.RequirePeerRuntimeSync()
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
			defer o.Retire()
			dispatch := d.beginPeerSyncDispatch(tc.event)
			ctx, r := d.BeginPeerRuntimeChange(t.Context())
			defer r.Release()
			absent := receiptTarget("removed")
			absent.Kind = PeerSyncEffectAbsent
			ids := receiptBind(t, d, ctx, 1, receiptTarget("a"), receiptTarget("b"), absent)
			o.Settle([]PeerSyncSettlement{{ID: ids[0], Revision: 1, Generation: o.Generation(), Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}}})
			if len(o.Snapshot(1)) != 0 {
				t.Fatal("unready evidence accepted")
			}
			d.publishPeerSyncTargets(ids)
			d.publishPeerSyncTargets(ids)
			if kicks.Load() != 1 {
				t.Fatal("publish not ready-once")
			}
			if got := len(o.Snapshot(1)); got != 3-tc.blocked {
				t.Fatalf("snapshot = %d", got)
			}
			if tc.blocked != 0 {
				o.Settle([]PeerSyncSettlement{{ID: ids[0], Revision: 1, Generation: o.Generation(), Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}}})
				if len(d.peerSync.pending) != 3 {
					t.Fatal("dispatch bypassed by direct settlement")
				}
			}
			d.finishPeerSyncDispatch(dispatch)
			if len(o.Snapshot(1)) != 3 {
				t.Fatal("dispatch failed to unblock")
			}
			wantKicks := int32(1)
			if tc.blocked != 0 {
				wantKicks++
			}
			if kicks.Load() != wantKicks {
				t.Fatal("completion did not rearm")
			}
			d.finishPeerSyncDispatch(dispatch)
			if kicks.Load() != wantKicks {
				t.Fatal("completion not idempotent")
			}
			receiptSettle(o, 1, PeerSyncResultConfirmed)
			if err := r.Await(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPeerSyncObserverAbandonmentKeepsDispatchAndKick(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := new(DB)
		var kicks atomic.Int32
		o, err := d.AttachPeerRuntimeSync(func() bool { kicks.Add(1); return true })
		if err != nil {
			t.Fatal(err)
		}
		defer o.Retire()
		dispatch := d.beginPeerSyncDispatch(PeerRevokeEvent{Kind: PeerRevokeUser, UserID: "user"})
		ctx, abandoned := d.BeginPeerRuntimeChange(t.Context())
		ids := receiptBind(t, d, ctx, 1, receiptTarget("old"))
		abandoned.Release()
		d.publishPeerSyncTargets(ids)
		if kicks.Load() != 1 {
			t.Fatal("release suppressed kick")
		}
		ctx, restored := d.BeginPeerRuntimeChange(t.Context())
		defer restored.Release()
		d.publishPeerSyncTargets(receiptBind(t, d, ctx, 2, receiptTarget("restore")))
		if len(o.Snapshot(2)) != 0 {
			t.Fatal("release erased outstanding dispatch")
		}
		d.finishPeerSyncDispatch(dispatch)
		if kicks.Load() != 3 {
			t.Fatal("dependent restore not rearmed")
		}
		receiptSettle(o, 2, PeerSyncResultConfirmed)
		if err := restored.Await(t.Context()); err != nil {
			t.Fatal(err)
		}
		parent, cancel := context.WithCancel(t.Context())
		ctx, admitted := d.BeginPeerRuntimeChange(parent)
		defer admitted.Release()
		writer, err := d.admitPeerSyncWrite(ctx)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		synctest.Wait()
		receiptWant(t, admitted, PeerSyncResultCanceled)
		ids = d.bindPeerSyncTargets(writer, 3, []PeerSyncTarget{receiptTarget("late")})
		d.finishPeerSyncWrite(writer)
		d.publishPeerSyncTargets(ids)
		if kicks.Load() != 4 {
			t.Fatal("cancellation during admitted write suppressed publish kick")
		}
		if len(o.Snapshot(3)) != 0 {
			t.Fatal("late commit added observation after freeze")
		}
	})
}

func TestPeerSyncObserverEnqueueRejectionAndRetireBinding(t *testing.T) {
	t.Parallel()
	d := new(DB)
	o, err := d.AttachPeerRuntimeSync(func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("rejected")))
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	receiptWant(t, r, PeerSyncResultUnavailable)
	ctx, late := d.BeginPeerRuntimeChange(t.Context())
	defer late.Release()
	writer, err := d.admitPeerSyncWrite(ctx)
	if err != nil {
		t.Fatal(err)
	}
	o.Retire()
	ids := d.bindPeerSyncTargets(writer, 2, []PeerSyncTarget{receiptTarget("late")})
	d.finishPeerSyncWrite(writer)
	d.publishPeerSyncTargets(ids)
	if err := late.Seal(); err != nil {
		t.Fatal(err)
	}
	receiptWant(t, late, PeerSyncResultUnavailable)
}

func TestPeerSyncObserverWriterAdmissionSnapshot(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		mode             string
		pinned, relevant bool
		want             PeerSyncResultKind
	}{
		{"first-write-restart", "live", false, true, PeerSyncResultUnavailable},
		{"pinned-write-restart", "live", true, true, PeerSyncResultUnavailable},
		{"irrelevant-restart", "live", false, false, PeerSyncResultNoEffect},
		{"missing-observer-then-attach", "required", false, true, PeerSyncResultUnavailable},
		{"legacy-then-attach", "legacy", false, true, PeerSyncResultNoEffect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := new(DB)
			var old *PeerSyncObserver
			switch tc.mode {
			case "live":
				old = receiptObserver(t, d)
			case "required":
				d.RequirePeerRuntimeSync()
			}
			ctx, r := d.BeginPeerRuntimeChange(t.Context())
			defer r.Release()
			if tc.pinned {
				d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("proved")))
				receiptSettle(old, 1, PeerSyncResultConfirmed)
			}
			writer, err := d.admitPeerSyncWrite(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if old != nil {
				old.Retire()
			}
			fresh := receiptObserver(t, d)
			var targets []PeerSyncTarget
			if tc.relevant {
				targets = []PeerSyncTarget{receiptTarget("late")}
			}
			ids := d.bindPeerSyncTargets(writer, 2, targets)
			d.finishPeerSyncWrite(writer)
			d.publishPeerSyncTargets(ids)
			adopted := fresh.Snapshot(2)
			receiptSettle(fresh, 2, PeerSyncResultConfirmed)
			if err := r.Seal(); err != nil {
				t.Fatal(err)
			}
			receiptWant(t, r, tc.want)
			if len(adopted) != 0 || len(d.peerSync.pending) != 0 || len(d.peerSync.publications) != 0 {
				t.Fatal("replacement adopted old writer or retained observation")
			}
			if !tc.relevant && r.pinned {
				t.Fatal("irrelevant writer pinned receipt")
			}
		})
	}
}

func TestPeerSyncObserverConcurrentReadsAndTerminalization(t *testing.T) {
	t.Parallel()
	d := new(DB)
	o := receiptObserver(t, d)
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	ids := receiptBind(t, d, ctx, 1, receiptTarget("a"))
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				_ = o.Snapshot(1)
				_, _ = r.Result()
				o.Settle([]PeerSyncSettlement{{ID: ids[0], Revision: 1, Generation: o.Generation(), Result: PeerSyncResult{Kind: PeerSyncResultConfirmed}}})
			}
		})
	}
	wg.Go(func() { d.publishPeerSyncTargets(ids); o.Retire() })
	wg.Go(r.Release)
	wg.Wait()
	result, terminal := r.Result()
	if !terminal {
		t.Fatal("not terminal")
	}
	if result.Kind != PeerSyncResultConfirmed && result.Kind != PeerSyncResultStopped && result.Kind != PeerSyncResultReleased {
		t.Fatal(result)
	}
	if len(d.peerSync.pending) != 0 {
		t.Fatal("terminal retained pending")
	}
}
