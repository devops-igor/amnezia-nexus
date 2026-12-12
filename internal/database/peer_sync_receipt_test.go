package database

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func receiptTarget(connection string) PeerSyncTarget {
	return PeerSyncTarget{UserID: "user", ConnectionID: connection, PeerPublicKey: "public-" + connection,
		AssignedIP: "192.0.2.1", Kind: PeerSyncEffectPresent}
}

func receiptObserver(t *testing.T, d *DB) *PeerSyncObserver {
	t.Helper()
	o, err := d.AttachPeerRuntimeSync(func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(o.Retire)
	return o
}

func receiptBind(t *testing.T, d *DB, ctx context.Context, revision uint64, targets ...PeerSyncTarget) []PeerSyncObligationID {
	t.Helper()
	r, err := d.admitPeerSyncWrite(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ids := d.bindPeerSyncTargets(r, revision, targets)
	d.finishPeerSyncWrite(r)
	return ids
}

func receiptSettle(o *PeerSyncObserver, covered uint64, kind PeerSyncResultKind) {
	for _, m := range o.Snapshot(covered) {
		o.Settle([]PeerSyncSettlement{{ID: m.ID, Revision: m.Revision, Generation: m.Generation,
			Result: PeerSyncResult{Kind: kind, Err: errors.New("untrusted detail")}}})
	}
}

func receiptWant(t *testing.T, r *PeerSyncReceipt, kind PeerSyncResultKind) {
	t.Helper()
	got, ok := r.Result()
	if !ok || got.Kind != kind {
		t.Fatalf("result = %v, %v; want %v", got, ok, kind)
	}
	if kind == PeerSyncResultNoEffect || kind == PeerSyncResultConfirmed {
		if got.Err != nil {
			t.Fatal(got.Err)
		}
	} else if !errors.Is(got.Err, ErrPeerRuntimeSync) {
		t.Fatalf("missing sentinel: %v", got.Err)
	}
}

func TestPeerSyncReceiptCompound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		first PeerSyncResultKind
		want  PeerSyncResultKind
	}{
		{"success", PeerSyncResultConfirmed, PeerSyncResultConfirmed},
		{"refusal", PeerSyncResultRefused, PeerSyncResultRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := new(DB)
			o := receiptObserver(t, d)
			ctx, r := d.BeginPeerRuntimeChange(t.Context())
			defer r.Release()
			d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("first")))
			receiptSettle(o, 1, tc.first)
			if _, ok := r.Result(); ok {
				t.Fatal("open compound completed")
			}
			d.publishPeerSyncTargets(receiptBind(t, d, ctx, 2, receiptTarget("second")))
			if err := r.Seal(); err != nil {
				t.Fatal(err)
			}
			if _, ok := r.Result(); ok {
				t.Fatal("unresolved second member completed")
			}
			receiptSettle(o, 2, PeerSyncResultConfirmed)
			receiptWant(t, r, tc.want)
			if len(d.peerSync.pending) != 0 {
				t.Fatal("retained pending members")
			}
			if tc.want == PeerSyncResultRefused && r.Await(t.Context()).Error() != ErrPeerRuntimeSync.Error() {
				t.Fatal("error detail was not redacted")
			}
		})
	}
}

func TestPeerSyncReceiptAdmission(t *testing.T) {
	t.Parallel()
	d := new(DB)
	o := receiptObserver(t, d)
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	if _, err := new(DB).admitPeerSyncWrite(ctx); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("different DB admitted")
	}
	nested, bad := d.BeginPeerRuntimeChange(ctx)
	defer bad.Release()
	receiptWant(t, bad, PeerSyncResultReleased)
	if _, err := d.admitPeerSyncWrite(nested); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("nested admitted")
	}
	writer, err := d.admitPeerSyncWrite(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Seal(); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("sealed during write")
	}
	if _, err := d.admitPeerSyncWrite(ctx); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("concurrent admission")
	}
	d.finishPeerSyncWrite(writer)
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	receiptWant(t, r, PeerSyncResultNoEffect)
	if _, err := d.admitPeerSyncWrite(ctx); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("sealed admitted")
	}
	o.Retire()
	if _, err := (*PeerSyncReceipt)(nil).Result(); err {
		t.Fatal("nil terminal")
	}
	if err := (*PeerSyncReceipt)(nil).Await(t.Context()); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("nil await succeeded")
	}
	if err := (*PeerSyncReceipt)(nil).Seal(); !errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatal("nil seal succeeded")
	}
	(*PeerSyncReceipt)(nil).Release()
}

func TestPeerSyncReceiptLifecyclePrecedence(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"cancel", "release", "retire", "timeout"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := new(DB)
				o := receiptObserver(t, d)
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx, r := d.BeginPeerRuntimeChange(parent)
				defer r.Release()
				d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("first")))
				receiptSettle(o, 1, PeerSyncResultRefused)
				d.publishPeerSyncTargets(receiptBind(t, d, ctx, 2, receiptTarget("second")))
				switch reason {
				case "cancel":
					cancel()
					synctest.Wait()
				case "release":
					r.Release()
				case "retire":
					o.Retire()
				case "timeout":
					time.Sleep(peerSyncReceiptLifetime)
					synctest.Wait()
				}
				receiptWant(t, r, PeerSyncResultRefused)
				if len(d.peerSync.pending) != 0 {
					t.Fatal("pending after lifecycle freeze")
				}
			})
		})
	}
}

func TestPeerSyncReceiptCancellationAndBounds(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"await", "abandoned", "completed"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := new(DB)
				o := receiptObserver(t, d)
				canceled, cancel := context.WithCancel(t.Context())
				cancel()
				ctx, r := d.BeginPeerRuntimeChange(canceled)
				defer r.Release()
				receiptWant(t, r, PeerSyncResultCanceled)
				if _, err := d.admitPeerSyncWrite(ctx); !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				ctx, pending := d.BeginPeerRuntimeChange(t.Context())
				defer pending.Release()
				d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("pending")))
				switch name {
				case "await":
					start := time.Now()
					if err := pending.Await(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal(err)
					}
					if time.Since(start) != peerSyncAwaitTimeout {
						t.Fatal("wrong await bound")
					}
					receiptWant(t, pending, PeerSyncResultTimedOut)
				case "abandoned":
					time.Sleep(peerSyncReceiptLifetime)
					synctest.Wait()
					receiptWant(t, pending, PeerSyncResultTimedOut)
				case "completed":
					receiptSettle(o, 1, PeerSyncResultConfirmed)
					if err := pending.Seal(); err != nil {
						t.Fatal(err)
					}
					time.Sleep(2 * peerSyncReceiptLifetime)
					synctest.Wait()
					pending.Release()
					receiptWant(t, pending, PeerSyncResultConfirmed)
					if err := pending.Await(canceled); err != nil {
						t.Fatal("terminal lost to cancellation")
					}
				}
				if len(d.peerSync.pending) != 0 {
					t.Fatal("abandoned pending")
				}
			})
		})
	}
}

func TestPeerSyncReceiptAwaitCancellationAndCompletion(t *testing.T) {
	t.Parallel()
	for _, completed := range []bool{false, true} {
		name := "canceled"
		if completed {
			name = "completed"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := new(DB)
				o := receiptObserver(t, d)
				ctx, r := d.BeginPeerRuntimeChange(t.Context())
				defer r.Release()
				d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("waiting")))
				waiting, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- r.Await(waiting) }()
				synctest.Wait()
				if completed {
					receiptSettle(o, 1, PeerSyncResultConfirmed)
				} else {
					cancel()
				}
				err := <-done
				if completed {
					if err != nil {
						t.Fatal(err)
					}
					receiptWant(t, r, PeerSyncResultConfirmed)
				} else {
					if !errors.Is(err, context.Canceled) {
						t.Fatal(err)
					}
					receiptWant(t, r, PeerSyncResultCanceled)
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) {
		d := new(DB)
		parent, cancel := context.WithDeadline(t.Context(), time.Now())
		defer cancel()
		_, r := d.BeginPeerRuntimeChange(parent)
		defer r.Release()
		receiptWant(t, r, PeerSyncResultTimedOut)
		if !errors.Is(r.Await(t.Context()), context.DeadlineExceeded) {
			t.Fatal("deadline cause lost")
		}
	})
}

func TestPeerSyncReceiptEarliestFailureAndRelease(t *testing.T) {
	t.Parallel()
	d := new(DB)
	o := receiptObserver(t, d)
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	ids := receiptBind(t, d, ctx, 1, receiptTarget("first"), receiptTarget("second"))
	d.publishPeerSyncTargets(ids)
	members := o.Snapshot(1)
	for _, index := range []int{1, 0} {
		m := members[index]
		kind := PeerSyncResultRefused
		if index == 0 {
			kind = PeerSyncResultFailed
		}
		o.Settle([]PeerSyncSettlement{{ID: m.ID, Revision: m.Revision, Generation: m.Generation, Result: PeerSyncResult{Kind: kind}}})
	}
	r.Release()
	r.Release()
	receiptWant(t, r, PeerSyncResultFailed)
	_, released := d.BeginPeerRuntimeChange(t.Context())
	released.Release()
	receiptWant(t, released, PeerSyncResultReleased)
}

func TestPeerSyncReceiptAwaitTimeoutTelemetry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := new(DB)
		o := receiptObserver(t, d)
		ctx, r := d.BeginPeerRuntimeChange(t.Context())
		defer r.Release()
		d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget("timeout")))
		done := make(chan error, 1)
		go func() { done <- r.Await(t.Context()) }()
		synctest.Wait()
		time.Sleep(10*time.Second - time.Nanosecond)
		synctest.Wait()
		if _, terminal := r.Result(); terminal || d.PeerSyncAwaitTimeouts() != 0 {
			t.Fatal("wait timed out before the preserved ten-second bound")
		}
		time.Sleep(time.Nanosecond)
		if err := <-done; !errors.Is(err, ErrPeerRuntimeSync) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("timeout error lost its sentinels: %v", err)
		}
		receiptWant(t, r, PeerSyncResultTimedOut)
		if d.PeerSyncAwaitTimeouts() != 1 || len(o.Snapshot(1)) != 0 {
			t.Fatal("actual wait timeout was not counted and observation removed")
		}
		receiptSettle(o, 1, PeerSyncResultConfirmed)
		r.Release()
		_ = r.Await(t.Context())
		time.Sleep(peerSyncReceiptLifetime)
		synctest.Wait()
		if d.PeerSyncAwaitTimeouts() != 1 {
			t.Fatal("terminal re-read or lifetime expiry counted as another wait timeout")
		}
		receiptWant(t, r, PeerSyncResultTimedOut)
	})
}

func TestPeerSyncReceiptNonWaitTimeoutTelemetry(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"canceled", "deadline", "abandoned", "confirmed", "refused", "no-effect", "result-wins"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := new(DB)
				o := receiptObserver(t, d)
				ctx, r := d.BeginPeerRuntimeChange(t.Context())
				defer r.Release()
				if name != "no-effect" {
					d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, receiptTarget(name)))
				}
				switch name {
				case "canceled":
					wait, cancel := context.WithCancel(t.Context())
					cancel()
					if !errors.Is(r.Await(wait), context.Canceled) {
						t.Fatal("cancellation was not preserved")
					}
				case "deadline":
					wait, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					if !errors.Is(r.Await(wait), context.DeadlineExceeded) {
						t.Fatal("caller deadline was not preserved")
					}
				case "abandoned":
					time.Sleep(peerSyncReceiptLifetime)
					synctest.Wait()
					receiptWant(t, r, PeerSyncResultTimedOut)
					_ = r.Await(t.Context())
				case "confirmed", "refused":
					kind := PeerSyncResultConfirmed
					if name == "refused" {
						kind = PeerSyncResultRefused
					}
					receiptSettle(o, 1, kind)
					_ = r.Await(t.Context())
					receiptWant(t, r, kind)
				case "no-effect":
					if err := r.Await(t.Context()); err != nil {
						t.Fatal(err)
					}
				case "result-wins":
					receiptSettle(o, 1, PeerSyncResultConfirmed)
					if err := r.Seal(); err != nil {
						t.Fatal(err)
					}
					// Model the timer branch losing the terminal-state recheck.
					r.timeoutAwait()
					receiptWant(t, r, PeerSyncResultConfirmed)
				}
				if got := d.PeerSyncAwaitTimeouts(); got != 0 {
					t.Fatalf("%s counted as an actual wait timeout: %d", name, got)
				}
			})
		})
	}
}
