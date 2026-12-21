package database

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func createAuthorizationTestServer(t *testing.T, db *DB, name string) int64 {
	t.Helper()
	id, err := db.CreateServer(context.Background(), &models.Server{
		Name:    name,
		Host:    "192.0.2.10",
		SSHPort: 22,
	})
	if err != nil {
		t.Fatalf("create server %q: %v", name, err)
	}
	return id
}

func TestLookupSNICatalogEntry(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	importedAt := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	entries := []models.SNICatalogEntry{
		sniCatalogEntry("ru", "mail.ru", 1000),
		sniCatalogEntry("ru", "yandex.ru", 10000),
	}
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202611", importedAt, len(entries)), entries); err != nil {
		t.Fatalf("replace ru snapshot: %v", err)
	}

	entry, found, err := db.LookupSNICatalogEntry(ctx, "ru", "yandex.ru")
	if err != nil || !found {
		t.Fatalf("lookup existing entry: found=%v err=%v", found, err)
	}
	if entry.Country != "ru" || entry.Hostname != "yandex.ru" || entry.Origin != "https://yandex.ru" ||
		entry.PopularityBucket != 10000 || entry.Snapshot != "202611" || !entry.ImportedAt.Equal(importedAt) {
		t.Fatalf("looked-up entry = %+v", entry)
	}
	if _, found, err := db.LookupSNICatalogEntry(ctx, "ru", "missing.ru"); err != nil || found {
		t.Fatalf("lookup missing hostname: found=%v err=%v, want false nil", found, err)
	}
	if _, found, err := db.LookupSNICatalogEntry(ctx, "de", "mail.ru"); err != nil || found {
		t.Fatalf("lookup hostname in absent country: found=%v err=%v, want false nil", found, err)
	}
}

func TestSNIServerAuthorizationsAuthorizeRevokeAndProvenance(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	serverA := createAuthorizationTestServer(t, db, "server-a")
	serverB := createAuthorizationTestServer(t, db, "server-b")
	firstAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	record, created, err := db.AuthorizeSNIServerDomain(ctx, serverA, "Mail.RU", "ru", "202611", firstAt)
	if err != nil {
		t.Fatalf("authorize mail.ru: %v", err)
	}
	if !created {
		t.Fatal("first authorization reported created=false")
	}
	if record.ServerID != serverA || record.Domain != "mail.ru" || record.Country != "ru" ||
		record.Snapshot != "202611" || !record.AuthorizedAt.Equal(firstAt) {
		t.Fatalf("authorized record = %+v", record)
	}

	// Re-authorizing the same domain is idempotent: the stored record keeps
	// its original provenance and authorized_at.
	laterAt := firstAt.Add(2 * time.Hour)
	again, createdAgain, err := db.AuthorizeSNIServerDomain(ctx, serverA, "mail.ru", "de", "202612", laterAt)
	if err != nil {
		t.Fatalf("re-authorize mail.ru: %v", err)
	}
	if createdAgain {
		t.Fatal("repeat authorization reported created=true")
	}
	if again != record {
		t.Fatalf("repeat authorization changed record: got %+v, want %+v", again, record)
	}

	if _, _, err := db.AuthorizeSNIServerDomain(ctx, serverA, "www.google.com", "ru", "202611", laterAt); err != nil {
		t.Fatalf("authorize www.google.com: %v", err)
	}
	listA, err := db.ListSNIServerAuthorizations(ctx, serverA)
	if err != nil {
		t.Fatalf("list server-a: %v", err)
	}
	if len(listA) != 2 || listA[0].Domain != "mail.ru" || listA[1].Domain != "www.google.com" {
		t.Fatalf("server-a authorizations = %+v, want deterministic mail.ru, www.google.com order", listA)
	}
	if listA[1].Country != "ru" || listA[1].Snapshot != "202611" || !listA[1].AuthorizedAt.Equal(laterAt) {
		t.Fatalf("second authorization provenance = %+v", listA[1])
	}

	// Another server has its own independent records.
	listB, err := db.ListSNIServerAuthorizations(ctx, serverB)
	if err != nil {
		t.Fatalf("list server-b: %v", err)
	}
	if len(listB) != 0 {
		t.Fatalf("server-b authorizations = %+v, want empty", listB)
	}
	if _, created, err := db.AuthorizeSNIServerDomain(ctx, serverB, "mail.ru", "ru", "202611", firstAt); err != nil || !created {
		t.Fatalf("authorize mail.ru for server-b: created=%v err=%v", created, err)
	}

	// Revoking one server's authorization is idempotent for that server and
	// leaves the other server's record untouched.
	removed, err := db.RevokeSNIServerDomain(ctx, serverA, "mail.ru")
	if err != nil || !removed {
		t.Fatalf("revoke server-a mail.ru: removed=%v err=%v", removed, err)
	}
	removed, err = db.RevokeSNIServerDomain(ctx, serverA, "mail.ru")
	if err != nil || removed {
		t.Fatalf("repeat revoke server-a mail.ru: removed=%v err=%v, want false nil", removed, err)
	}
	listA, err = db.ListSNIServerAuthorizations(ctx, serverA)
	if err != nil {
		t.Fatalf("list server-a after revoke: %v", err)
	}
	if len(listA) != 1 || listA[0].Domain != "www.google.com" {
		t.Fatalf("server-a authorizations after revoke = %+v", listA)
	}
	listB, err = db.ListSNIServerAuthorizations(ctx, serverB)
	if err != nil {
		t.Fatalf("list server-b after server-a revoke: %v", err)
	}
	if len(listB) != 1 || listB[0].Domain != "mail.ru" {
		t.Fatalf("server-b authorizations after server-a revoke = %+v", listB)
	}

	// An unknown server is refused by the foreign key rather than silently
	// storing an orphan authorization.
	if _, _, err := db.AuthorizeSNIServerDomain(ctx, 999999, "mail.ru", "ru", "202611", firstAt); err == nil {
		t.Fatal("authorize for unknown server succeeded, want foreign key error")
	}

	// Invalid identity/provenance input is refused explicitly.
	for _, tc := range []struct {
		name                      string
		serverID                  int64
		domain, country, snapshot string
	}{
		{"zero server", 0, "mail.ru", "ru", "202611"},
		{"empty domain", serverA, "", "ru", "202611"},
		{"empty country", serverA, "mail.ru", "", "202611"},
		{"empty snapshot", serverA, "mail.ru", "ru", ""},
	} {
		if _, _, err := db.AuthorizeSNIServerDomain(ctx, tc.serverID, tc.domain, tc.country, tc.snapshot, firstAt); !errors.Is(err, ErrSNIServerAuthorizationInvalid) {
			t.Errorf("%s: error = %v, want ErrSNIServerAuthorizationInvalid", tc.name, err)
		}
	}
	if _, err := db.RevokeSNIServerDomain(ctx, 0, "mail.ru"); !errors.Is(err, ErrSNIServerAuthorizationInvalid) {
		t.Errorf("revoke zero server error = %v, want ErrSNIServerAuthorizationInvalid", err)
	}
	if _, err := db.RevokeSNIServerDomain(ctx, serverA, ""); !errors.Is(err, ErrSNIServerAuthorizationInvalid) {
		t.Errorf("revoke empty domain error = %v, want ErrSNIServerAuthorizationInvalid", err)
	}
}

func TestSNIServerAuthorizationsMigrationAndCascade(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	serverID := createAuthorizationTestServer(t, db, "migration-server")
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// A database that predates the table gets it from the additive migration,
	// and running the migration again is idempotent.
	if _, err := db.sqlDB.ExecContext(ctx, `DROP TABLE sni_server_authorizations`); err != nil {
		t.Fatalf("drop table to simulate pre-migration database: %v", err)
	}
	if err := db.migrateSNIServerAuthorizations(ctx); err != nil {
		t.Fatalf("migrate sni server authorizations: %v", err)
	}
	if _, _, err := db.AuthorizeSNIServerDomain(ctx, serverID, "mail.ru", "ru", "202611", at); err != nil {
		t.Fatalf("authorize after migration: %v", err)
	}
	if err := db.migrateSNIServerAuthorizations(ctx); err != nil {
		t.Fatalf("repeat migrate sni server authorizations: %v", err)
	}
	records, err := db.ListSNIServerAuthorizations(ctx, serverID)
	if err != nil || len(records) != 1 || records[0].Domain != "mail.ru" {
		t.Fatalf("records after repeat migration = %+v err=%v", records, err)
	}

	// Deleting the server removes its authorizations through the foreign key.
	if deleted, err := db.DeleteServer(ctx, serverID); err != nil || !deleted {
		t.Fatalf("delete server: deleted=%v err=%v", deleted, err)
	}
	records, err = db.ListSNIServerAuthorizations(ctx, serverID)
	if err != nil {
		t.Fatalf("list after server delete: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("authorizations survived server delete: %+v", records)
	}
}
