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
	entries := []models.SNICatalogEntry{sniCatalogEntry("ru", "mail.ru", 1000), sniCatalogEntry("ru", "www.google.com", 1000)}
	for _, snap := range []models.SNICatalogSnapshot{sniCatalogSnapshot("ru", "202611", firstAt, 2), sniCatalogSnapshot("de", "202612", firstAt, 2)} {
		if err := db.ReplaceSNICatalogSnapshot(ctx, snap, entries); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(id int64, domain, country, month string, at time.Time) (models.SNIServerAuthorization, bool, error) {
		return db.AuthorizeSNIServerDomain(ctx, SNIServerAuthorizationRequest{
			ServerID: id, ServerHost: "192.0.2.10", Domain: domain, Country: country, Snapshot: month,
			MaxTargets: 32, AuthorizedAt: at, PermissionConfirmed: true,
		})
	}

	record, created, err := grant(serverA, "Mail.RU", "ru", "202611", firstAt)
	if err != nil {
		t.Fatalf("authorize mail.ru: %v", err)
	}
	if !created {
		t.Fatal("first authorization reported created=false")
	}
	if record.ServerID != serverA || record.Domain != "mail.ru" || record.Country != "ru" ||
		record.Snapshot != "202611" || !record.AuthorizedAt.Equal(firstAt) ||
		record.ServerHost != "192.0.2.10" || record.HostFingerprint != "" || !record.PermissionConfirmed {
		t.Fatalf("authorized record = %+v", record)
	}

	// Re-authorizing the same domain is idempotent: the stored record keeps
	// its original provenance and authorized_at.
	laterAt := firstAt.Add(2 * time.Hour)
	again, createdAgain, err := grant(serverA, "mail.ru", "de", "202612", laterAt)
	if err != nil {
		t.Fatalf("re-authorize mail.ru: %v", err)
	}
	if createdAgain {
		t.Fatal("repeat authorization reported created=true")
	}
	if again != record {
		t.Fatalf("repeat authorization changed record: got %+v, want %+v", again, record)
	}

	if _, _, err := grant(serverA, "www.google.com", "ru", "202611", laterAt); err != nil {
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
	if _, created, err := grant(serverB, "mail.ru", "ru", "202611", firstAt); err != nil || !created {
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

	// An unknown server cannot acquire an orphan authorization.
	if _, _, err := grant(999999, "mail.ru", "ru", "202611", firstAt); !errors.Is(err, ErrSNIServerCandidateChanged) {
		t.Fatalf("authorize for unknown server: %v", err)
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
		if _, _, err := grant(tc.serverID, tc.domain, tc.country, tc.snapshot, firstAt); !errors.Is(err, ErrSNIServerAuthorizationInvalid) {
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

func TestSNIServerAuthorizationsRefuseStaleCandidateAndHost(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := t.Context()
	serverID := createAuthorizationTestServer(t, db, "selected-server")
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	entries := []models.SNICatalogEntry{sniCatalogEntry("ru", "mail.ru", 1000)}
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202612", at, 1), entries); err != nil {
		t.Fatal(err)
	}
	req := SNIServerAuthorizationRequest{ServerID: serverID, ServerHost: "192.0.2.10", Domain: "mail.ru",
		Country: "ru", Snapshot: "202611", MaxTargets: 32, AuthorizedAt: at, PermissionConfirmed: true}
	if _, _, err := db.AuthorizeSNIServerDomain(ctx, req); !errors.Is(err, ErrSNIServerCandidateChanged) {
		t.Fatalf("authorize from replaced snapshot: %v", err)
	}
	if err := db.UpdateServer(ctx, serverID, map[string]any{"host": "192.0.2.11"}); err != nil {
		t.Fatal(err)
	}
	req.Snapshot = "202612"
	if _, _, err := db.AuthorizeSNIServerDomain(ctx, req); !errors.Is(err, ErrSNIServerCandidateChanged) {
		t.Fatalf("authorize from replaced server address: %v", err)
	}
	if rows, generation, err := db.SNIServerAuthorizations(ctx, serverID); err != nil || len(rows) != 0 || generation != 0 {
		t.Fatalf("refused grants changed state: %+v generation %d err %v", rows, generation, err)
	}
	req.ServerHost = "192.0.2.11"
	if record, created, err := db.AuthorizeSNIServerDomain(ctx, req); err != nil || !created || record.Snapshot != "202612" {
		t.Fatalf("current candidate control: %+v created=%v err=%v", record, created, err)
	}
}

func TestSNIServerAuthorizationsMigrationAndCascade(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	serverID := createAuthorizationTestServer(t, db, "migration-server")
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202611", at, 1), []models.SNICatalogEntry{sniCatalogEntry("ru", "mail.ru", 1000)}); err != nil {
		t.Fatal(err)
	}

	// Simulate a database that predates the additive tables.
	if _, err := db.sqlDB.ExecContext(ctx, `DROP TABLE sni_server_authorizations; DROP TABLE sni_server_authorization_generations`); err != nil {
		t.Fatalf("drop table to simulate pre-migration database: %v", err)
	}
	if err := db.migrateSNIServerAuthorizations(ctx); err != nil {
		t.Fatalf("migrate sni server authorizations: %v", err)
	}
	if _, _, err := db.AuthorizeSNIServerDomain(ctx, SNIServerAuthorizationRequest{
		ServerID: serverID, ServerHost: "192.0.2.10", Domain: "mail.ru", Country: "ru", Snapshot: "202611",
		MaxTargets: 32, AuthorizedAt: at, PermissionConfirmed: true,
	}); err != nil {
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

func seedSNIAuthorizationCatalog(t *testing.T, db *DB, domains ...string) time.Time {
	t.Helper()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	entries := make([]models.SNICatalogEntry, 0, len(domains))
	for _, domain := range domains {
		entries = append(entries, sniCatalogEntry("ru", domain, 1000))
	}
	if err := db.ReplaceSNICatalogSnapshot(t.Context(), sniCatalogSnapshot("ru", "202611", at, len(entries)), entries); err != nil {
		t.Fatal(err)
	}
	return at
}

func TestSNIServerAuthorizationRequiresPermissionAttestation(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := t.Context()
	serverID := createAuthorizationTestServer(t, db, "attestation-server")
	at := seedSNIAuthorizationCatalog(t, db, "mail.ru")
	req := SNIServerAuthorizationRequest{
		ServerID: serverID, ServerHost: "192.0.2.10", Domain: "mail.ru", Country: "ru",
		Snapshot: "202611", MaxTargets: 32, AuthorizedAt: at,
	}

	// Missing/false attestation is refused before any row or generation exists.
	if _, created, err := db.AuthorizeSNIServerDomain(ctx, req); !errors.Is(err, ErrSNIServerAuthorizationInvalid) || created {
		t.Fatalf("unattested authorize = created=%v err=%v, want invalid refusal", created, err)
	}
	if rows, generation, err := db.SNIServerAuthorizations(ctx, serverID); err != nil || len(rows) != 0 || generation != 0 {
		t.Fatalf("unattested authorize changed state: %+v generation %d err %v", rows, generation, err)
	}

	// Missing host is refused explicitly.
	req.PermissionConfirmed = true
	req.ServerHost = ""
	if _, _, err := db.AuthorizeSNIServerDomain(ctx, req); !errors.Is(err, ErrSNIServerAuthorizationInvalid) {
		t.Fatalf("authorize without server host = %v, want ErrSNIServerAuthorizationInvalid", err)
	}

	// Explicit attestation succeeds and is recorded.
	req.ServerHost = "192.0.2.10"
	record, created, err := db.AuthorizeSNIServerDomain(ctx, req)
	if err != nil || !created || !record.PermissionConfirmed || record.ServerHost != "192.0.2.10" {
		t.Fatalf("attested authorize = %+v created=%v err=%v", record, created, err)
	}
}

func TestSNIServerAuthorizationBindsHostAndFingerprint(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := t.Context()
	serverA := createAuthorizationTestServer(t, db, "bound-a")
	serverB := createAuthorizationTestServer(t, db, "bound-b")
	serverC := createAuthorizationTestServer(t, db, "bound-c")
	at := seedSNIAuthorizationCatalog(t, db, "mail.ru")
	if err := db.SaveKnownHostFingerprint(ctx, serverA, "SHA256:aaa"); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveKnownHostFingerprint(ctx, serverB, "SHA256:bbb"); err != nil {
		t.Fatal(err)
	}
	grant := func(serverID int64, host, fingerprint string) (models.SNIServerAuthorization, bool, error) {
		return db.AuthorizeSNIServerDomain(ctx, SNIServerAuthorizationRequest{
			ServerID: serverID, ServerHost: host, HostFingerprint: fingerprint, Domain: "mail.ru",
			Country: "ru", Snapshot: "202611", MaxTargets: 32, AuthorizedAt: at, PermissionConfirmed: true,
		})
	}
	active := func(serverID int64) ([]models.SNIServerAuthorization, int64) {
		t.Helper()
		rows, generation, err := db.SNIServerAuthorizations(ctx, serverID)
		if err != nil {
			t.Fatalf("read active grants for %d: %v", serverID, err)
		}
		return rows, generation
	}

	if _, created, err := grant(serverA, "192.0.2.10", "SHA256:aaa"); err != nil || !created {
		t.Fatalf("grant server-a: created=%v err=%v", created, err)
	}
	if _, created, err := grant(serverB, "192.0.2.10", "SHA256:bbb"); err != nil || !created {
		t.Fatalf("grant server-b: created=%v err=%v", created, err)
	}
	if rows, generation := active(serverA); len(rows) != 1 || rows[0].HostFingerprint != "SHA256:aaa" || generation != 1 {
		t.Fatalf("server-a initial active = %+v generation %d", rows, generation)
	}

	// Host change deactivates the old grant without deleting it; another
	// server's grant is unaffected.
	if err := db.UpdateServer(ctx, serverA, map[string]any{"host": "192.0.2.11"}); err != nil {
		t.Fatal(err)
	}
	if rows, generation := active(serverA); len(rows) != 0 || generation != 1 {
		t.Fatalf("server-a active after host change = %+v generation %d, want none/1", rows, generation)
	}
	if rows, generation := active(serverB); len(rows) != 1 || generation != 1 {
		t.Fatalf("server-b active after server-a host change = %+v generation %d", rows, generation)
	}
	if _, _, err := grant(serverA, "192.0.2.10", "SHA256:aaa"); !errors.Is(err, ErrSNIServerCandidateChanged) {
		t.Fatalf("stale-host authorize error = %v, want ErrSNIServerCandidateChanged", err)
	}
	if rows, generation := active(serverA); len(rows) != 0 || generation != 1 {
		t.Fatalf("stale-host refusal changed state: %+v generation %d", rows, generation)
	}

	// Explicit re-authorization replaces the stale row and advances generation.
	replaced, created, err := grant(serverA, "192.0.2.11", "SHA256:aaa")
	if err != nil || !created || replaced.ServerHost != "192.0.2.11" {
		t.Fatalf("re-authorize server-a after host change = %+v created=%v err=%v", replaced, created, err)
	}
	if rows, generation := active(serverA); len(rows) != 1 || rows[0].ServerHost != "192.0.2.11" || generation != 2 {
		t.Fatalf("server-a active after host re-auth = %+v generation %d", rows, generation)
	}

	// A verified fingerprint change also deactivates the grant until re-auth.
	if err := db.SaveKnownHostFingerprint(ctx, serverA, "SHA256:ccc"); err != nil {
		t.Fatal(err)
	}
	if rows, generation := active(serverA); len(rows) != 0 || generation != 2 {
		t.Fatalf("server-a active after fingerprint change = %+v generation %d", rows, generation)
	}
	if _, _, err := grant(serverA, "192.0.2.11", "SHA256:aaa"); !errors.Is(err, ErrSNIServerCandidateChanged) {
		t.Fatalf("stale-fingerprint authorize error = %v, want ErrSNIServerCandidateChanged", err)
	}
	if rows, generation := active(serverA); len(rows) != 0 || generation != 2 {
		t.Fatalf("stale-fingerprint refusal changed state: %+v generation %d", rows, generation)
	}
	replaced, created, err = grant(serverA, "192.0.2.11", "SHA256:ccc")
	if err != nil || !created || replaced.HostFingerprint != "SHA256:ccc" {
		t.Fatalf("re-authorize server-a after fingerprint change = %+v created=%v err=%v", replaced, created, err)
	}
	if rows, generation := active(serverA); len(rows) != 1 || rows[0].HostFingerprint != "SHA256:ccc" || generation != 3 {
		t.Fatalf("server-a active after fingerprint re-auth = %+v generation %d", rows, generation)
	}

	// A server with no known fingerprint binds the host with an empty
	// fingerprint; a later fingerprint still requires re-authorization.
	if _, created, err := grant(serverC, "192.0.2.10", ""); err != nil || !created {
		t.Fatalf("grant server-c without fingerprint: created=%v err=%v", created, err)
	}
	if rows, generation := active(serverC); len(rows) != 1 || rows[0].HostFingerprint != "" || generation != 1 {
		t.Fatalf("server-c active without fingerprint = %+v generation %d", rows, generation)
	}
	if err := db.SaveKnownHostFingerprint(ctx, serverC, "SHA256:ddd"); err != nil {
		t.Fatal(err)
	}
	if rows, generation := active(serverC); len(rows) != 0 || generation != 1 {
		t.Fatalf("server-c active after later fingerprint = %+v generation %d", rows, generation)
	}
	if _, _, err := grant(serverC, "192.0.2.10", ""); !errors.Is(err, ErrSNIServerCandidateChanged) {
		t.Fatalf("empty-fingerprint authorize after known fingerprint = %v", err)
	}
	if _, created, err := grant(serverC, "192.0.2.10", "SHA256:ddd"); err != nil || !created {
		t.Fatalf("re-authorize server-c with fingerprint: created=%v err=%v", created, err)
	}
	if rows, generation := active(serverC); len(rows) != 1 || rows[0].HostFingerprint != "SHA256:ddd" || generation != 2 {
		t.Fatalf("server-c active after fingerprint re-auth = %+v generation %d", rows, generation)
	}
}

func TestSNIServerAuthorizationMigrationAddsColumnsAndDeactivatesLegacyRows(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := t.Context()
	serverID := createAuthorizationTestServer(t, db, "legacy-server")
	at := seedSNIAuthorizationCatalog(t, db, "mail.ru")

	// Simulate the pre-attestation/pre-host-binding schema with a legacy row.
	if _, err := db.sqlDB.ExecContext(ctx, `DROP TABLE sni_server_authorizations`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sqlDB.ExecContext(ctx, `DROP TABLE sni_server_authorization_generations`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sqlDB.ExecContext(ctx, `CREATE TABLE sni_server_authorizations (
		server_id INTEGER NOT NULL, domain TEXT NOT NULL, country TEXT NOT NULL, snapshot TEXT NOT NULL,
		authorized_at TEXT NOT NULL, PRIMARY KEY (server_id, domain),
		FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sqlDB.ExecContext(ctx, `CREATE TABLE sni_server_authorization_generations (
		server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE, generation INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sqlDB.ExecContext(ctx, `INSERT INTO sni_server_authorizations (server_id, domain, country, snapshot, authorized_at)
		VALUES (?, 'mail.ru', 'ru', '202611', ?)`, serverID, formatTime(at)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sqlDB.ExecContext(ctx, `INSERT INTO sni_server_authorization_generations (server_id, generation) VALUES (?, 1)`, serverID); err != nil {
		t.Fatal(err)
	}

	if err := db.migrateSNIServerAuthorizations(ctx); err != nil {
		t.Fatalf("migrate legacy authorization table: %v", err)
	}
	if err := db.migrateSNIServerAuthorizations(ctx); err != nil {
		t.Fatalf("repeat migrate legacy authorization table: %v", err)
	}
	// The legacy row is preserved but inactive: no stored attestation and no
	// bound host/fingerprint, so it must not appear authorized.
	rows, generation, err := db.SNIServerAuthorizations(ctx, serverID)
	if err != nil || len(rows) != 0 || generation != 1 {
		t.Fatalf("legacy row active after migration: %+v generation %d err %v", rows, generation, err)
	}
	var host, fingerprint string
	var confirmed int
	if err := db.sqlDB.QueryRowContext(ctx, `SELECT server_host, host_fingerprint, permission_confirmed
		FROM sni_server_authorizations WHERE server_id = ? AND domain = 'mail.ru'`, serverID).
		Scan(&host, &fingerprint, &confirmed); err != nil {
		t.Fatal(err)
	}
	if host != "" || fingerprint != "" || confirmed != 0 {
		t.Fatalf("legacy row defaults = host %q fingerprint %q confirmed %d", host, fingerprint, confirmed)
	}

	// Explicit re-confirmation replaces the legacy row and advances generation.
	record, created, err := db.AuthorizeSNIServerDomain(ctx, SNIServerAuthorizationRequest{
		ServerID: serverID, ServerHost: "192.0.2.10", HostFingerprint: "", Domain: "mail.ru",
		Country: "ru", Snapshot: "202611", MaxTargets: 32, AuthorizedAt: at, PermissionConfirmed: true,
	})
	if err != nil || !created || !record.PermissionConfirmed {
		t.Fatalf("re-confirm legacy row = %+v created=%v err=%v", record, created, err)
	}
	rows, generation, err = db.SNIServerAuthorizations(ctx, serverID)
	if err != nil || len(rows) != 1 || generation != 2 {
		t.Fatalf("active after legacy re-confirm = %+v generation %d err %v", rows, generation, err)
	}
	var count int
	if err := db.sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sni_server_authorizations WHERE server_id = ?`, serverID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("legacy re-confirm row count = %d, want 1", count)
	}
}
