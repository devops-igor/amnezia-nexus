package handlers

// Newer presence against a row another refresh has already retired.
//
// The two inventory answers the ledger records are ordered by the instant their listing
// was taken, and that ordering is decided inside the write, against the row as it is
// stored. What the write must also settle is the row's content, not merely which answer
// wins the instant: presence and absence cannot both describe one instant, so the answer
// carrying the newer listing has to leave the row saying present.
//
// These cases hold two order refreshes that both load the row while it is live, and let
// the earlier one commit its omission first. The later one then resumes holding an
// affirmative listing. Ordering alone would accept its instant and leave the absence in
// place, which is a row whose newest observation contradicts its own absence columns - and
// every consumer of those columns, setup admission included, reads the absence.
//
// The row is addressed by the statement, never by the caller's copy, so no case here can be
// satisfied by clearing the caller's in-memory value.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// readOrdersThroughHandler runs the real orders endpoint and returns the response, without
// any testing assertion, so a case can call it from the goroutine that represents a second
// concurrent request.
func readOrdersThroughHandler(h *Handlers) *httptest.ResponseRecorder {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/orders", nil).WithContext(
		middleware.WithSession(ctx, &models.SessionData{UserID: "overlap-admin", Role: models.RoleAdmin}))
	w := httptest.NewRecorder()
	h.GigahostOrdersHandler(w, req)
	return w
}

// TestNewerPresenceClearsAnAbsenceCommittedByAnOverlappingRead is the F1007-06 regression.
//
// The overlap is produced by the provider fixture, not by a flag: each inventory read
// signals that it has been entered and then waits, so the test decides which answers have
// been committed before the other resumes. Because the handler loads the ledger row before
// issuing that read, a read that has been entered is a request that is holding its own copy
// of the row.
func TestNewerPresenceClearsAnAbsenceCommittedByAnOverlappingRead(t *testing.T) {
	const (
		orderID          = "ord_overlap_presence"
		address          = "198.51.100.151"
		providerServerID = int64(8901)
	)

	cases := []struct {
		name string
		// overlap decides whether the second request loads its copy of the row before the
		// first answer is committed. The sequential case is the control: the same two
		// answers applied one after the other, through the same handler.
		overlap bool
	}{
		{name: "overlapping reads", overlap: true},
		{name: "sequential control", overlap: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _ := setupTestHandlers(t)
			seedExistenceOrder(t, h, orderID, providerServerID, models.PurchaseOriginPanelPurchase)
			if err := h.db.SetGigahostOrderProviderAccount(context.Background(), orderID, existenceAccount); err != nil {
				t.Fatalf("record the order's account: %v", err)
			}

			enteredOlder := make(chan struct{})
			enteredNewer := make(chan struct{})
			releaseOlder := make(chan struct{})
			releaseNewer := make(chan struct{})
			var olderOnce, newerOnce, releaseOlderOnce, releaseNewerOnce sync.Once
			var calls atomic.Int32

			h.SetGigahostClient(&mockGigahostClient{
				getAccountFn: func(context.Context) (*gigahost.AccountInfo, error) {
					return &gigahost.AccountInfo{CustID: existenceAccount}, nil
				},
				getServersFn: func(ctx context.Context) ([]gigahost.ServerInfo, error) {
					switch calls.Add(1) {
					case 1:
						// The older listing: complete, attributed, and omitting the
						// order. It describes an instant before the newer one.
						olderOnce.Do(func() { close(enteredOlder) })
						select {
						case <-releaseOlder:
						case <-ctx.Done():
							return nil, ctx.Err()
						}
						return nil, nil
					case 2:
						// The newer listing names the order as live.
						newerOnce.Do(func() { close(enteredNewer) })
						select {
						case <-releaseNewer:
						case <-ctx.Done():
							return nil, ctx.Err()
						}
						return []gigahost.ServerInfo{{
							ID: providerServerID, OrderID: orderID, IPv4: address, Status: gigahost.StatusReady,
						}}, nil
					default:
						return nil, fmt.Errorf("unexpected inventory read %d", calls.Load())
					}
				},
			})

			var wg sync.WaitGroup
			defer wg.Wait()
			olderDone := make(chan *httptest.ResponseRecorder, 1)
			newerDone := make(chan *httptest.ResponseRecorder, 1)

			// The first request loads the live row and then waits on its answer.
			wg.Add(1)
			go func() {
				defer wg.Done()
				olderDone <- readOrdersThroughHandler(h)
			}()
			waitForSignal(t, enteredOlder, "the first inventory read")

			if tc.overlap {
				// The second request loads the same live row while the first is still
				// waiting on its own answer.
				wg.Add(1)
				go func() {
					defer wg.Done()
					newerDone <- readOrdersThroughHandler(h)
				}()
				waitForSignal(t, enteredNewer, "the second inventory read")
			}

			// The older omission is committed while the second request still holds the
			// row it loaded before that write.
			releaseOlderOnce.Do(func() { close(releaseOlder) })
			olderResponse := <-olderDone
			if olderResponse.Code != http.StatusOK {
				t.Fatalf("the older request answered %d: %s", olderResponse.Code, olderResponse.Body.String())
			}
			if !storedOrder(t, h, orderID).ProviderAbsent() {
				t.Fatal("the fixture did not commit the older omission, so this case proves nothing")
			}

			if !tc.overlap {
				// The control issues the second request only now, so its copy of the
				// row already carries the absence.
				wg.Add(1)
				go func() {
					defer wg.Done()
					newerDone <- readOrdersThroughHandler(h)
				}()
				waitForSignal(t, enteredNewer, "the sequential second inventory read")
			}

			releaseNewerOnce.Do(func() { close(releaseNewer) })
			newerResponse := <-newerDone
			if newerResponse.Code != http.StatusOK {
				t.Fatalf("the newer request answered %d: %s", newerResponse.Code, newerResponse.Body.String())
			}
			body := newerResponse.Body.String()

			// The durable row, the response that reported the newer listing, and the
			// detail consumer must all agree that this deployment is present.
			stored := storedOrder(t, h, orderID)
			if stored.ProviderAbsent() {
				t.Fatalf("a newer listing left the older absence durable: %+v", stored)
			}
			if stored.ProviderAbsentAccountID != "" {
				t.Fatalf("the absence account survived a newer listing: %q", stored.ProviderAbsentAccountID)
			}
			if stored.ProviderObservedAt == "" {
				t.Fatalf("the newer listing recorded no observation instant: %+v", stored)
			}
			if absenceMark(t, body, orderID) {
				t.Fatalf("the response that observed a live deployment reported it absent: %s", body)
			}
			detail, err := h.GetGigahostDeployStatus(context.Background(), orderID)
			if err != nil {
				t.Fatalf("read the deployment detail: %v", err)
			}
			if detail.ProviderAbsent {
				t.Fatal("the detail consumer reported the deployment absent after a newer listing named it live")
			}
		})
	}
}

// waitForSignal blocks until the fixture reports that it has been reached, so a case fails
// on a missing interleaving rather than hanging.
func waitForSignal(t *testing.T, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s was never reached", what)
	}
}

// setOrderUpdatedAt writes the row's updated_at directly, so a case can tell an unchanged
// value from a value that merely landed in the same second as the one before it.
func setOrderUpdatedAt(t *testing.T, h *Handlers, orderID string, at time.Time) {
	t.Helper()
	if _, err := h.db.SQLDB().ExecContext(context.Background(),
		`UPDATE gigahost_orders SET updated_at = ? WHERE order_id = ?`,
		at.UTC().Format(time.RFC3339), orderID); err != nil {
		t.Fatalf("set updated_at for %s: %v", orderID, err)
	}
}

// TestPresenceAndItsInstantCannotDisagreeInTheStore is the store-level statement of the
// same rule, asserted directly on the two columns that were allowed to disagree.
//
// It also pins the one behavior the write must keep: an answer that repeats what the ledger
// already holds leaves updated_at alone, because that column means "this row changed" rather
// than "this order was re-read". The column is set to a known instant first, so "unchanged"
// is a comparison rather than a coincidence of the same second.
func TestPresenceAndItsInstantCannotDisagreeInTheStore(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	ctx := context.Background()
	const orderID = "ord_presence_store_rule"
	seedExistenceOrder(t, h, orderID, 8902, models.PurchaseOriginPanelPurchase)

	at := existenceObservationAt(0)
	newer := at.Add(30 * time.Minute)
	recorded := time.Date(2026, 11, 20, 6, 0, 0, 0, time.UTC)

	if err := h.db.SetGigahostOrderAbsence(ctx, orderID, at, existenceAccount, true); err != nil {
		t.Fatalf("record the absence: %v", err)
	}
	if !storedOrder(t, h, orderID).ProviderAbsent() {
		t.Fatalf("the fixture did not record an absence: %+v", storedOrder(t, h, orderID))
	}
	setOrderUpdatedAt(t, h, orderID, recorded)

	if err := h.db.SetGigahostOrderPresenceObservation(ctx, orderID, newer); err != nil {
		t.Fatalf("record the newer presence: %v", err)
	}

	stored := storedOrder(t, h, orderID)
	if stored.ProviderAbsent() || stored.ProviderAbsentAccountID != "" {
		t.Fatalf("presence left the absence columns behind: %+v", stored)
	}
	if stored.ProviderObservedAt != newer.Format(time.RFC3339Nano) {
		t.Fatalf("the presence instant was not recorded: %q", stored.ProviderObservedAt)
	}
	// Replacing an absence is a change to the row, so it moves updated_at.
	if !stored.UpdatedAt.After(recorded) {
		t.Fatalf("clearing an absence did not move updated_at: %v", stored.UpdatedAt)
	}

	// A later listing that repeats the recorded existence state still advances the
	// instant, and leaves updated_at where it was.
	setOrderUpdatedAt(t, h, orderID, recorded)
	later := newer.Add(30 * time.Minute)
	if err := h.db.SetGigahostOrderPresenceObservation(ctx, orderID, later); err != nil {
		t.Fatalf("record a later listing: %v", err)
	}
	repeated := storedOrder(t, h, orderID)
	if !repeated.UpdatedAt.Equal(recorded) {
		t.Fatalf("an answer repeating the recorded existence moved updated_at to %v", repeated.UpdatedAt)
	}
	if repeated.ProviderAbsent() {
		t.Fatalf("a later listing re-introduced an absence: %+v", repeated)
	}
	if repeated.ProviderObservedAt != later.Format(time.RFC3339Nano) {
		t.Fatalf("the later listing's instant was not recorded: %q", repeated.ProviderObservedAt)
	}
}
