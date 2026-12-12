package database

// Direct contracts of the durable credential principal record (issue #408
// F408-06): written once, never replaced, and independent of the rows teardown
// deletes.

import (
	"context"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// credentialFixture creates one user with one portal connection and returns the
// user id and the credential (peer public key) it was issued.
func credentialFixture(t *testing.T, db *DB, username string) (string, string) {
	t.Helper()
	ctx := context.Background()
	userID, err := db.CreateUser(ctx, &models.User{Username: username, Role: "user", Enabled: true})
	if err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	credential := "credential-" + username
	if _, err := db.CreateConnection(ctx, &models.UserConnection{
		UserID:       userID,
		ServerID:     0,
		Protocol:     "awg",
		ClientID:     credential,
		ClientParams: map[string]any{"assigned_ip": "10.100.0.77"},
	}); err != nil {
		t.Fatalf("create connection for %s: %v", username, err)
	}
	return userID, credential
}

func TestPeerCredentialPrincipalsAreWriteOnceAndOutliveEveryTeardownRow(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	ownerA, credential := credentialFixture(t, db, "credential-owner")
	ownerB, _ := credentialFixture(t, db, "credential-target")

	if bindings, err := db.GetPeerCredentialPrincipals(ctx); err != nil {
		t.Fatalf("read empty record: %v", err)
	} else if len(bindings) != 0 {
		t.Fatalf("a fresh installation already holds bindings: %+v", bindings)
	}

	if err := db.RecordPeerCredentialPrincipals(ctx, map[string]string{credential: ownerA}); err != nil {
		t.Fatalf("record credential principal: %v", err)
	}
	if got, ok, _ := bindingsFor(t, db, credential); !ok || got != ownerA {
		t.Fatalf("recorded principal = %q (recorded=%v), want %q", got, ok, ownerA)
	}

	// Write-once: recording the SAME credential for another principal changes
	// nothing, so the record can never be used to launder a transfer.
	if err := db.RecordPeerCredentialPrincipals(ctx, map[string]string{credential: ownerB}); err != nil {
		t.Fatalf("repeat recording: %v", err)
	}
	if got, ok, _ := bindingsFor(t, db, credential); !ok || got != ownerA {
		t.Fatalf("the first binding was replaced: %q (recorded=%v), want %q", got, ok, ownerA)
	}

	// Empty and blank inputs write nothing and report no error.
	if err := db.RecordPeerCredentialPrincipals(ctx, nil); err != nil {
		t.Fatalf("recording nothing: %v", err)
	}
	if err := db.RecordPeerCredentialPrincipals(ctx, map[string]string{"": ownerA, "credential-blank": ""}); err != nil {
		t.Fatalf("recording blank bindings: %v", err)
	}
	if bindings, err := db.GetPeerCredentialPrincipals(ctx); err != nil || len(bindings) != 1 {
		t.Fatalf("blank bindings were stored: %+v (%v)", bindings, err)
	}

	// The rows teardown actually deletes can go: the CONNECTION row that named
	// the credential-principal pair, and the USER row itself. The record is
	// keyed by the credential, so neither deletion can reach it.
	if _, err := db.ExecContext(ctx, `DELETE FROM user_connections WHERE user_id = ?`, ownerA); err != nil {
		t.Fatalf("delete connection rows: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, ownerA); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if got, ok, _ := bindingsFor(t, db, credential); !ok || got != ownerA {
		t.Fatalf("the credential's principal did not survive the teardown rows: %q (recorded=%v)", got, ok)
	}
}

func TestPeerCredentialPrincipalSingleReadMatchesTheMap(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	ownerA, credential := credentialFixture(t, db, "single-read-owner")

	// An unrecorded credential and a blank key are both "not known", never a
	// conflict.
	if _, ok, err := db.GetPeerCredentialPrincipal(ctx, credential); err != nil || ok {
		t.Fatalf("unrecorded credential: found=%v err=%v", ok, err)
	}
	if _, ok, err := db.GetPeerCredentialPrincipal(ctx, ""); err != nil || ok {
		t.Fatalf("blank credential: found=%v err=%v", ok, err)
	}

	if err := db.RecordPeerCredentialPrincipals(ctx, map[string]string{credential: ownerA}); err != nil {
		t.Fatalf("record credential principal: %v", err)
	}
	got, ok, err := db.GetPeerCredentialPrincipal(ctx, credential)
	if err != nil || !ok || got != ownerA {
		t.Fatalf("single read = %q (found=%v err=%v), want %q", got, ok, err, ownerA)
	}
	// It must answer exactly what the map read answers, so the config-issuance
	// consumer and the reconciler cannot drift.
	viaMap, mapFound, err := bindingsFor(t, db, credential)
	if err != nil || !mapFound || viaMap != got {
		t.Fatalf("single read %q disagrees with map read %q (found=%v err=%v)", got, viaMap, mapFound, err)
	}
}

func TestPeerCredentialPrincipalsReportUnusableStorage(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()

	// A statement the storage cannot run is reported, not swallowed: the
	// reconciler fails the pass closed rather than deciding without history.
	if _, err := db.ExecContext(ctx, "DROP TABLE peer_credential_principals"); err != nil {
		t.Fatalf("drop record table: %v", err)
	}
	if err := db.RecordPeerCredentialPrincipals(ctx, map[string]string{"credential-x": "user-x"}); err == nil {
		t.Fatal("recording into a missing table reported success")
	}
	if _, err := db.GetPeerCredentialPrincipals(ctx); err == nil {
		t.Fatal("reading a missing table reported success")
	}
	if _, _, err := db.GetPeerCredentialPrincipal(ctx, "credential-x"); err == nil {
		t.Fatal("single-key read of a missing table reported success")
	}
}

// bindingsFor reads one credential's recorded principal.
func bindingsFor(t *testing.T, db *DB, credential string) (string, bool, error) {
	t.Helper()
	bindings, err := db.GetPeerCredentialPrincipals(context.Background())
	if err != nil {
		return "", false, err
	}
	userID, ok := bindings[credential]
	return userID, ok, nil
}
