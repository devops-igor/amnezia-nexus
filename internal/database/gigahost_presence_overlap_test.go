package database

// The presence writer against a row it did not load.
//
// SetGigahostOrderPresenceObservation used to write only the observation instant, because
// the caller was supposed to clear an absence through the other writer when its own copy of
// the row carried one. That copy is a snapshot taken before the provider call, so it says
// nothing about the row the statement is about to address: an inventory read that began
// earlier can commit an absence while a later, affirmative read is still waiting.
//
// These cases take the snapshot explicitly - the row is read while live, the absence is then
// committed by the other writer, and only then is the presence recorded from the stale copy
// - so the interleaving is produced rather than assumed.

import (
	"context"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// seedOverlapOrder records one live ready order with a recorded owner.
func seedOverlapOrder(t *testing.T, db *DB, orderID string) {
	t.Helper()
	now := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	if err := db.InsertGigahostOrder(context.Background(), &models.GigahostOrder{
		OrderID: orderID, Status: "ready", ServerID: 9001, AssignedIP: "198.51.100.161",
		ProviderAccountID: "1111", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed order: %v", err)
	}
}

// TestPresenceObservationClearsAnAbsenceCommittedAfterTheCallerLoadedTheRow is the store
// half of the overlapping-refresh finding.
//
// The caller's copy is loaded first and is live. Another writer then records an absence,
// which is what an earlier inventory read does when its answer arrives late. The presence
// write is made from the stale copy and must still leave the row saying present: the
// decision belongs to the row the statement addresses, not to the copy in the caller.
func TestPresenceObservationClearsAnAbsenceCommittedAfterTheCallerLoadedTheRow(t *testing.T) {
	ctx := context.Background()
	older := time.Date(2026, 11, 29, 9, 5, 0, 0, time.UTC)
	newer := older.Add(30 * time.Minute)

	cases := []struct {
		name string
		// overlap decides whether the competing absence is committed after the caller
		// loaded its copy. The sequential case is the control: the same through the
		// same writers, with the presence written from a copy that already knew.
		overlap bool
	}{
		{name: "absent committed after the snapshot", overlap: true},
		{name: "sequential control", overlap: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := openSetupIntentTestDB(t)
			const orderID = "ord_presence_overlap_store"
			seedOverlapOrder(t, db, orderID)

			// What one request holds when its provider read is issued.
			snapshot, found, err := db.GetGigahostOrder(ctx, orderID)
			if err != nil || !found {
				t.Fatalf("load the snapshot: found=%v err=%v", found, err)
			}
			if snapshot.ProviderAbsent() {
				t.Fatalf("the fixture snapshot already carries an absence: %+v", snapshot)
			}

			if tc.overlap {
				// Another refresh commits its own omission while this one waits.
				if err := db.SetGigahostOrderAbsence(ctx, orderID, older, "1111", true); err != nil {
					t.Fatalf("commit the competing absence: %v", err)
				}
			}

			// The older listing is applied from the snapshot this request loaded.
			if err := db.SetGigahostOrderPresenceObservation(ctx, orderID, newer); err != nil {
				t.Fatalf("record the presence: %v", err)
			}

			stored, found, err := db.GetGigahostOrder(ctx, orderID)
			if err != nil || !found {
				t.Fatalf("reload: found=%v err=%v", found, err)
			}
			if stored.ProviderAbsent() {
				t.Fatalf("the newer listing left the absence durable: %+v", stored)
			}
			if stored.ProviderAbsentAccountID != "" {
				t.Fatalf("the absence account survived the newer listing: %q", stored.ProviderAbsentAccountID)
			}
			if stored.ProviderObservedAt != newer.Format(time.RFC3339Nano) {
				t.Fatalf("the presence instant = %q, want %q", stored.ProviderObservedAt, newer.Format(time.RFC3339Nano))
			}
		})
	}
}
