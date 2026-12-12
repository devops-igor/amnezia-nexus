package database

// Direct contracts of the durable-authority ledger that binds a resolver
// publication to the access changes it was derived from (issue #408 F408-02A).

import (
	"context"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// authorityFixture creates one user with one portal connection so both
// ownership identities of a key exist.
func authorityFixture(t *testing.T, db *DB, username string) (userID, connectionID string) {
	t.Helper()
	ctx := context.Background()
	userID, err := db.CreateUser(ctx, &models.User{Username: username, Role: "user", Enabled: true})
	if err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	connectionID, err = db.CreateConnection(ctx, &models.UserConnection{
		UserID:   userID,
		ServerID: 0,
		Protocol: "awg",
		ClientID: "peer-" + username,
	})
	if err != nil {
		t.Fatalf("create portal connection for %s: %v", username, err)
	}
	return userID, connectionID
}

func TestPeerAuthorityBaselineTracksCommittedOwnershipChanges(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	userID, connectionID := authorityFixture(t, db, "authority-user")
	otherUser, otherConn := authorityFixture(t, db, "authority-other")

	key := PeerAuthorityKey{UserID: userID, ConnectionID: connectionID}
	otherKey := PeerAuthorityKey{UserID: otherUser, ConnectionID: otherConn}
	baseline := db.PeerAuthorityBaseline([]PeerAuthorityKey{key, otherKey})
	if db.PeerAuthoritySuperseded(baseline, key) {
		t.Fatal("a fresh baseline already reports the key as superseded")
	}

	// An access-relevant update supersedes that user's identity and nothing
	// else.
	if ok, err := db.UpdateUser(ctx, userID, map[string]any{"traffic_limit": 4096}); err != nil || !ok {
		t.Fatalf("update traffic limit: ok=%v err=%v", ok, err)
	}
	if !db.PeerAuthoritySuperseded(baseline, key) {
		t.Fatal("a committed eligibility change did not supersede its owner")
	}
	if db.PeerAuthoritySuperseded(baseline, otherKey) {
		t.Fatal("a change to one user superseded an unrelated owner")
	}

	// An update that cannot change eligibility does not supersede.
	afterAccess := db.PeerAuthorityBaseline([]PeerAuthorityKey{key})
	if ok, err := db.UpdateUser(ctx, userID, map[string]any{"password_hash": "hash"}); err != nil || !ok {
		t.Fatalf("update password hash: ok=%v err=%v", ok, err)
	}
	if db.PeerAuthoritySuperseded(afterAccess, key) {
		t.Fatal("a non-eligibility update superseded the owner")
	}

	// A quantity update that cannot cross the quota boundary does not
	// supersede; crossing it does.
	beforeQuota := db.PeerAuthorityBaseline([]PeerAuthorityKey{key})
	if _, err := db.AddUserTraffic(ctx, userID, 10, 10); err != nil {
		t.Fatalf("add traffic below the limit: %v", err)
	}
	if db.PeerAuthoritySuperseded(beforeQuota, key) {
		t.Fatal("traffic below the quota superseded the owner")
	}
	if ok, err := db.UpdateUser(ctx, userID, map[string]any{"traffic_limit": 5}); err != nil || !ok {
		t.Fatalf("lower the quota: ok=%v err=%v", ok, err)
	}
	if !db.PeerAuthoritySuperseded(beforeQuota, key) {
		t.Fatal("crossing the quota did not supersede the owner")
	}

	// An update of a user that does not exist records nothing.
	beforeMissing := db.PeerAuthorityBaseline([]PeerAuthorityKey{otherKey})
	if ok, err := db.UpdateUser(ctx, "missing-user", map[string]any{"enabled": false}); err != nil || ok {
		t.Fatalf("update missing user: ok=%v err=%v", ok, err)
	}
	if db.PeerAuthoritySuperseded(beforeMissing, otherKey) {
		t.Fatal("a write that changed nothing superseded an owner")
	}

	// A key the baseline never saw cannot be published from it.
	if !db.PeerAuthoritySuperseded(baseline, PeerAuthorityKey{UserID: "unknown", ConnectionID: "unknown"}) {
		t.Fatal("an unrecorded ownership identity was not treated as superseded")
	}
}

func TestPeerAuthorityPeerWideDeleteSupersedesEveryOwner(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	userID, connectionID := authorityFixture(t, db, "authority-wide")
	key := PeerAuthorityKey{UserID: userID, ConnectionID: connectionID}
	baseline := db.PeerAuthorityBaseline([]PeerAuthorityKey{key})

	// A portal-wide delete (server 0) invalidates every portal peer's
	// authorization at once, so no in-flight publication may republish any of
	// them.
	if n, err := db.DeleteConnectionsByServerID(ctx, 0); err != nil || n != 1 {
		t.Fatalf("delete portal connections: n=%d err=%v", n, err)
	}
	if !db.PeerAuthoritySuperseded(baseline, key) {
		t.Fatal("a portal-wide delete did not invalidate the owner")
	}

	// The same operation with nothing to delete records no invalidation.
	quiet := db.PeerAuthorityBaseline([]PeerAuthorityKey{key})
	if n, err := db.DeleteConnectionsByServerID(ctx, 0); err != nil || n != 0 {
		t.Fatalf("delete nothing: n=%d err=%v", n, err)
	}
	if db.PeerAuthoritySuperseded(quiet, key) {
		t.Fatal("an empty portal-wide delete invalidated an owner")
	}
}

func TestPeerAuthorityRevisionTracksTheLatestCommitPerIdentity(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	userID, connectionID := authorityFixture(t, db, "authority-revision")
	otherUser, otherConn := authorityFixture(t, db, "authority-revision-other")
	key := PeerAuthorityKey{UserID: userID, ConnectionID: connectionID}
	otherKey := PeerAuthorityKey{UserID: otherUser, ConnectionID: otherConn}

	// This is the durable ordering a reconciliation coverage watermark is
	// measured against: an unchanged identity keeps its revision, and a
	// committed access change moves its owner past every earlier revision.
	base := db.PeerAuthorityRevision()
	revisions := db.PeerAuthorityRevisions([]PeerAuthorityKey{key, otherKey})
	if revisions[key] > base || revisions[otherKey] > base {
		t.Fatalf("a key revision (%d/%d) exceeds the global revision %d",
			revisions[key], revisions[otherKey], base)
	}

	if ok, err := db.UpdateUser(ctx, userID, map[string]any{"enabled": false}); err != nil || !ok {
		t.Fatalf("commit an eligibility change: ok=%v err=%v", ok, err)
	}
	afterUser := db.PeerAuthorityRevision()
	if afterUser <= base {
		t.Fatalf("a committed access change did not advance the revision: %d -> %d", base, afterUser)
	}
	updated := db.PeerAuthorityRevisions([]PeerAuthorityKey{key, otherKey})
	if updated[key] != afterUser {
		t.Fatalf("the changed key reports revision %d, want the commit's %d", updated[key], afterUser)
	}
	if updated[otherKey] >= afterUser {
		t.Fatalf("an unrelated key reports the changed key's revision: %d", updated[otherKey])
	}

	// A connection-level change moves that connection identity, and the key
	// reports the later of its two identities.
	params := map[string]any{"assigned_ip": "10.0.0.2"}
	if ok, err := db.UpdateConnection(ctx, connectionID, map[string]any{"client_params": params}); err != nil || !ok {
		t.Fatalf("commit a connection change: ok=%v err=%v", ok, err)
	}
	afterConn := db.PeerAuthorityRevision()
	if afterConn <= afterUser {
		t.Fatalf("the connection change did not advance the revision: %d -> %d", afterUser, afterConn)
	}
	if got := db.PeerAuthorityRevisions([]PeerAuthorityKey{key})[key]; got != afterConn {
		t.Fatalf("the key reports revision %d, want its connection's %d", got, afterConn)
	}
}

func TestPeerAuthorityResetAndBumpPathsAreTracked(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	userID, connectionID := authorityFixture(t, db, "authority-reset")
	key := PeerAuthorityKey{UserID: userID, ConnectionID: connectionID}
	if _, err := db.AddUserTraffic(ctx, userID, 7, 3); err != nil {
		t.Fatalf("seed traffic: %v", err)
	}

	beforeBump := db.PeerAuthorityBaseline([]PeerAuthorityKey{key})
	if ok, _, err := db.UpdateUserAndBumpSession(ctx, userID, map[string]any{"traffic_used": 0}); err != nil || !ok {
		t.Fatalf("update user and bump session: ok=%v err=%v", ok, err)
	}
	if !db.PeerAuthoritySuperseded(beforeBump, key) {
		t.Fatal("the session-bumping access update did not supersede its owner")
	}

	beforeMonthly := db.PeerAuthorityBaseline([]PeerAuthorityKey{key})
	stored, err := db.GetUser(ctx, userID)
	if err != nil || stored == nil {
		t.Fatalf("read user for the monthly reset: %v", err)
	}
	monthlyMarker := stored.MonthlyResetAt
	if ok, err := db.ResetUserMonthlyTraffic(ctx, userID, monthlyMarker, UserTrafficTotals{}, time.Now().UTC().Format(time.RFC3339)); err != nil || !ok {
		t.Fatalf("reset monthly traffic: ok=%v err=%v", ok, err)
	}
	if !db.PeerAuthoritySuperseded(beforeMonthly, key) {
		t.Fatal("the monthly reset did not supersede its owner")
	}

	beforePeriod := db.PeerAuthorityBaseline([]PeerAuthorityKey{key})
	stored, err = db.GetUser(ctx, userID)
	if err != nil || stored == nil {
		t.Fatalf("read user for the period reset: %v", err)
	}
	periodMarker := stored.LastResetAt
	if ok, err := db.ResetUserPeriodTraffic(ctx, userID, periodMarker, string(stored.TrafficResetStrategy), 0, time.Now().UTC().Format(time.RFC3339)); err != nil || !ok {
		t.Fatalf("reset period traffic: ok=%v err=%v", ok, err)
	}
	if !db.PeerAuthoritySuperseded(beforePeriod, key) {
		t.Fatal("the period reset did not supersede its owner")
	}
}
