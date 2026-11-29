package handlers

// One retirement decision, asked by every polling consumer.
//
// GigahostOrder.Retired is the panel's single definition of "this order's life is
// over": a recorded provider absence, a recorded ending (cancelled, deleted,
// terminated), or a failure no onboarding journal accompanies. The provider
// observation loop used to answer the same question with its own terminal-status list,
// and the two disagreed in both directions:
//
//   - `error` with no setup journal is provider-final in the model (finished) while the
//     local list treated it as progress, so the panel kept polling a deployment the
//     provider had ended before any setup work existed;
//   - a `failed` row the panel's own onboarding journal accompanies is recoverable in
//     the model (still live) while the local list stopped asking, so a job an operator
//     could retry stopped being managed.
//
// The measurement is the provider request log, not the rendered label: each case names
// one recorded spelling and asserts which orders the list asked the provider about. A
// presentation-only assertion would pass while the loop still polled.

import (
	"context"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// retirementSpellings are the recorded statuses the model and the loop must agree about,
// with the answer the shared predicate gives.
var retirementSpellings = []struct {
	status   string
	retired  bool
	why      string
	journal  bool
	orderID  string
	wantGone bool
}{
	{
		status:  "cancelled",
		retired: true,
		why:     "a cancellation is the order's own ending",
	},
	{
		status:  "canceled",
		retired: true,
		why:     "the provider spells a cancellation both ways",
	},
	{
		status:  "deleted",
		retired: true,
		why:     "a deletion claims the deployment is gone",
	},
	{
		status:  "terminated",
		retired: true,
		why:     "termination is the deletion spelling the provider also uses",
	},
	{
		status:  "failed",
		retired: true,
		why:     "a failure with no onboarding journal is provider-final",
	},
	{
		status:  "error",
		retired: true,
		why:     "`error` is the provider's second spelling of `failed` and is provider-final too",
	},
	{
		status:  "failed",
		retired: false,
		why:     "a failure the panel's own onboarding journal accompanies is recoverable",
		journal: true,
	},
	{
		status:  "ready",
		retired: false,
		why:     "a provider-ready deployment is still live",
	},
	{
		status:  "active",
		retired: false,
		why:     "`active` is the provider's other word for a running VPS",
	},
	{
		status:  "deploying",
		retired: false,
		why:     "a deployment in progress is still live",
	},
	{
		status:  "pending",
		retired: false,
		why:     "an accepted order whose deployment has not started is still live",
	},
}

// TestThePollingLoopUsesTheOrdersOwnRetirementDecision pins the shared predicate against
// the recorded vocabulary, so a spelling added to the model cannot miss the loop.
func TestThePollingLoopUsesTheOrdersOwnRetirementDecision(t *testing.T) {
	for _, tc := range retirementSpellings {
		t.Run(tc.status+"/journal="+boolLabel(tc.journal), func(t *testing.T) {
			order := &GigahostOrderRecord{OrderID: "ord_spelling", Status: tc.status}
			if tc.journal {
				order.Step = "installing_protocol"
			}
			if got := gigahostOrderSettled(order); got != tc.retired {
				t.Fatalf("gigahostOrderSettled(%q, journal=%v) = %v, want %v: %s",
					tc.status, tc.journal, got, tc.retired, tc.why)
			}
			if got := gigahostOrderProviderGap(order); got == tc.retired {
				t.Fatalf("the polling gap must be the complement of the retirement decision: "+
					"settled=%v gap=%v for %q (journal=%v)", tc.retired, got, tc.status, tc.journal)
			}
		})
	}
}

func boolLabel(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// TestEveryRecordedSpellingDecidesTheProviderRequestTheSameWay is the behavioural half:
// one order per spelling, one list read, and the provider request log is the observation.
//
// The rows belong to a different provider account than the one that answers, so the
// reconciliation records no existence observation for any of them (one account's listing
// says nothing about another account's orders). That isolates the question this test is
// about - which rows the polling loop still asks the provider about - from the separate
// question of what a listing establishes. A row the model calls finished must not be
// asked about; a row it calls live must be, because a status the panel does not recognise
// as an ending is a deployment it still manages.
func TestEveryRecordedSpellingDecidesTheProviderRequestTheSameWay(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	const answeringAccount = "4242"
	// The rows were bought under another account, which is the ordinary state after a
	// credential change. No existence observation is recorded for them.
	const owningAccount = "9999"

	type seeded struct {
		orderID string
		status  string
		journal bool
		retired bool
	}
	var seededOrders []seeded
	for i, tc := range retirementSpellings {
		orderID := "ord_spelling_" + string(rune('a'+i))
		if err := h.saveGigahostOrder(ctx, &GigahostOrderRecord{
			OrderID:           orderID,
			Status:            tc.status,
			ServerID:          int64(8000 + i),
			AssignedIP:        "198.51.100." + string(rune('1'+i%9)),
			ProviderAccountID: owningAccount,
			CreatedAt:         now,
			UpdatedAt:         now,
		}); err != nil {
			t.Fatalf("seed %q: %v", orderID, err)
		}
		// The onboarding journal's step is written by the progress writer, which is the
		// only writer of that column. A fixture that set the field on the insert would
		// assert against a value the store never persisted.
		if tc.journal {
			if err := h.db.RecordGigahostDeployProgress(ctx, database.GigahostDeployProgress{
				OrderID: orderID,
				Status:  tc.status,
				Step:    "installing_protocol",
			}); err != nil {
				t.Fatalf("journal the install attempt for %q: %v", orderID, err)
			}
		}
		seededOrders = append(seededOrders, seeded{
			orderID: orderID, status: tc.status, journal: tc.journal, retired: tc.retired,
		})
	}

	// The detail read is what a polled row performs. It answers with no status, which is
	// "the provider said nothing useful" - so this test measures which rows were asked
	// about, never what the answer happened to be.
	detailReads := map[string]int{}
	h.SetGigahostClient(&mockGigahostClient{
		getAccountFn: func(context.Context) (*gigahost.AccountInfo, error) {
			return &gigahost.AccountInfo{CustID: answeringAccount}, nil
		},
		getServersFn: func(context.Context) ([]gigahost.ServerInfo, error) { return nil, nil },
		getDeployStatusFn: func(_ context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
			detailReads[orderID]++
			return &gigahost.DeployStatusResponse{OrderID: orderID}, nil
		},
	})

	read := gigahostOrderStatusRead(t, h, "")
	if read.Orders == "" {
		t.Fatalf("the list response is empty")
	}

	for _, s := range seededOrders {
		// The fixture's own premise: no row acquired an existence observation, so the
		// measurement below is about the retirement decision and nothing else.
		if stored := storedOrder(t, h, s.orderID); stored.ProviderAbsent() {
			t.Fatalf("%q acquired an existence observation the fixture did not intend", s.status)
		}
		// The measurement: a finished row is not asked about at all.
		if s.retired && detailReads[s.orderID] != 0 {
			t.Errorf("%q (journal=%v) is finished, yet the list asked the provider about it %d time(s)",
				s.status, s.journal, detailReads[s.orderID])
		}
		// The negative direction: a live row must still be asked about, or the loop has
		// stopped managing a deployment that exists.
		if !s.retired && detailReads[s.orderID] == 0 {
			t.Errorf("%q (journal=%v) is still live, yet the list never asked the provider about it",
				s.status, s.journal)
		}
	}
}
