package handlers

// An ordinary orders refresh must not overwrite an authoritative ending it began before.
//
// The remaining route is not the progress writer and not the install admission. The
// ordinary provider-observation commit had a repair-only consistency check: it refused a
// write only when another reader had recorded a newer repair, so an ending that changed no
// repair stamp - a provider cancellation, or a terminal failure with no journal behind it -
// left the older answer free to replace it.
//
// These cases force the exact overlap the finding describes. One admin refresh reads a live
// ledger row and then waits on the provider's detail answer; a second refresh receives an
// explicit terminal status and commits it durably first. The inventory still lists the host
// in the cancelled case, so there is no absence stamp to fall back on - the recorded status
// is the only authority that can stop the older answer. When the first refresh returns, its
// answer must not replace the cancellation, either in durable state or in the response it
// renders.
//
// Every case carries the identical interleaving against a live order, which is what makes the
// assertion about the order's life rather than about a fence existing. The material effect is
// asserted after the ending: a setup submission for that order must answer 409/order_ended
// and perform nothing.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// refreshRaceCase is one forced overlap: what the older refresh is waiting to answer with,
// and what the newer refresh commits while it waits.
type refreshRaceCase struct {
	name string
	// olderStatus is the answer the waiting refresh eventually returns. It is the answer
	// that was true when that read began.
	olderStatus string
	// newerStatus is what the second refresh commits first. A live value is the control.
	newerStatus string
	// noJournal says the ending status this case records is a provider-final failure, which
	// is only final when no onboarding journal step accompanies it. The row is otherwise
	// staged mid-setup, so this case must be recorded through the journal-free status write.
	noJournal bool
	// wantEnded is whether the durable row must still read as ended afterwards.
	wantEnded bool
}

// clearGigahostOrderJournalStep removes the onboarding journal step from one ledger row, so a
// recorded failure on it is provider-final rather than a recoverable setup outcome. It writes
// the ledger column directly because no production entry point clears a step: the column is
// written once by the journal and read as evidence of an attempt.
func clearGigahostOrderJournalStep(t *testing.T, h *Handlers, orderID string) {
	t.Helper()
	if _, err := h.db.SQLDB().ExecContext(context.Background(),
		`UPDATE gigahost_orders SET step = '' WHERE order_id = ?`, orderID); err != nil {
		t.Fatalf("clear the journal step for %s: %v", orderID, err)
	}
}

func TestOrdinaryRefreshCannotOverwriteAnEndingItBeganBefore(t *testing.T) {
	cases := []refreshRaceCase{
		{
			name:        "cancellation-committed-first",
			olderStatus: gigahost.StatusReady,
			newerStatus: statusCancelled,
			wantEnded:   true,
		},
		{
			name:        "provider-final-failure-committed-first",
			olderStatus: gigahost.StatusReady,
			newerStatus: gigahost.StatusFailed,
			wantEnded:   true,
			noJournal:   true,
		},
		{
			name:        "live-control",
			olderStatus: gigahost.StatusReady,
			newerStatus: gigahost.StatusReady,
			wantEnded:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const orderID = "ord_refresh_overlap"
			const providerServerID = int64(7891)
			const ip = "198.51.100.91"

			env := immediateDeployEnv(t, orderID, providerServerID, ip)
			// The order is mid-setup, not finished: its row is live and the provider still
			// lists the host. A finished row would be skipped as terminal before the detail
			// read, which is a different case than the one this finding names.
			if err := env.h.updateDeployOrderStatus(context.Background(), orderID,
				DeployStatusSSHVerifying, DeployStatusSSHVerifying, "", providerServerID, 0, ip); err != nil {
				t.Fatalf("record the in-flight ledger row: %v", err)
			}
			if tc.noJournal {
				// A provider-final failure is only final when no onboarding journal step
				// accompanies it; the row is otherwise staged mid-setup, so its step is
				// cleared to make the incoming failure the hard stop this case is about
				// rather than a journal-backed failure a retry is supposed to recover from.
				clearGigahostOrderJournalStep(t, env.h, orderID)
			}
			if stored := storedOrder(t, env.h, orderID); stored.Retired() {
				t.Fatalf("the fixture must start from a live order: %+v", stored)
			}

			// The detail answer the older refresh is waiting on. The newer refresh runs
			// while it is blocked, and returns its own answer.
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()

			var calls int
			env.provider.getDeployStatusFn = func(callCtx context.Context, _ string) (*gigahost.DeployStatusResponse, error) {
				calls++
				status := tc.olderStatus
				if calls > 1 {
					status = tc.newerStatus
				}
				if calls == 1 {
					// This answer is the old one, and it is held until the newer refresh
					// has committed its own.
					close(entered)
					select {
					case <-release:
					case <-callCtx.Done():
						return nil, callCtx.Err()
					}
				}
				return &gigahost.DeployStatusResponse{
					OrderID: orderID, ServerID: providerServerID, AssignedIP: ip, Status: status,
				}, nil
			}

			read := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "/api/admin/hosting/gigahost/orders", nil)
				req = req.WithContext(middleware.WithSession(req.Context(),
					&models.SessionData{UserID: "fixture-admin", Role: models.RoleAdmin}))
				w := httptest.NewRecorder()
				env.h.GigahostOrdersHandler(w, req)
				return w
			}

			older := make(chan *httptest.ResponseRecorder, 1)
			go func() { older <- read() }()
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the older refresh never reached the provider, so this case proves nothing")
			}

			newer := read()
			if newer.Code != http.StatusOK {
				t.Fatalf("the newer refresh answered %d: %s", newer.Code, newer.Body.String())
			}
			committed := storedOrder(t, env.h, orderID)
			if got := committed.Retired(); got != tc.wantEnded {
				t.Fatalf("the newer refresh committed retired=%v, want %v: %+v", got, tc.wantEnded, committed)
			}

			unblock()
			var olderResponse *httptest.ResponseRecorder
			select {
			case olderResponse = <-older:
			case <-time.After(10 * time.Second):
				t.Fatal("the older refresh did not finish")
			}
			if olderResponse.Code != http.StatusOK {
				t.Fatalf("the older refresh answered %d: %s", olderResponse.Code, olderResponse.Body.String())
			}

			after := storedOrder(t, env.h, orderID)
			if tc.wantEnded {
				// The whole finding: a recorded ending survives an observation that began
				// before it, and the durable value is still the ending itself rather than
				// whatever the senior writer happened to hold.
				if !after.Retired() {
					t.Errorf("the older refresh erased the recorded ending: status=%q absence=%q",
						after.Status, after.ProviderAbsentAt)
				}
				if !strings.EqualFold(strings.TrimSpace(after.Status), tc.newerStatus) {
					t.Errorf("the ending was replaced: status=%q, want the recorded %q", after.Status, tc.newerStatus)
				}
				if after.ProviderAbsent() {
					t.Errorf("no absence was observed, so the row must not carry one: %+v", after)
				}
			} else {
				// The control: the identical overlap with a live answer everywhere still
				// records the provider's progress. Without this, the cases above would also
				// pass if the writer simply refused everything.
				if after.Retired() || after.Status != gigahost.StatusReady {
					t.Errorf("the live control lost its provider progress: %+v", after)
				}
			}

			// The material consumer effect: a setup submission for this order must be
			// refused by the entry guard, with the same closed-set code a late request gets,
			// and must perform nothing.
			code, body := deployImmediate(t, env, orderID)
			registered := env.registeredServer(providerServerID) != nil
			installs := env.counters.totalInstalls()

			if tc.wantEnded {
				if code != http.StatusConflict || !strings.Contains(body, orderEndedCode) {
					t.Errorf("setup for the ended order answered %d without code %q: %s", code, orderEndedCode, body)
				}
				if registered {
					t.Error("setup registered a panel server for the ended order")
				}
				if installs != 0 {
					t.Errorf("setup performed %d protocol installations for the ended order", installs)
				}
				return
			}

			if code != http.StatusOK {
				t.Fatalf("live control setup answered %d: %s", code, body)
			}
			if !registered {
				t.Error("live control setup did not register a panel server")
			}
			if installs != 1 {
				t.Errorf("live control installs = %d, want 1", installs)
			}
		})
	}
}
