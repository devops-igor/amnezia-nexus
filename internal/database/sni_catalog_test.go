package database

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func sniCatalogEntry(country, hostname string, bucket int) models.SNICatalogEntry {
	return models.SNICatalogEntry{
		Country:          country,
		Origin:           models.SNICatalogOriginForHostname(hostname),
		Hostname:         hostname,
		PopularityBucket: bucket,
	}
}

func sniCatalogSnapshot(country, snapshot string, importedAt time.Time, entries int) models.SNICatalogSnapshot {
	return models.SNICatalogSnapshot{
		Country:    country,
		Snapshot:   snapshot,
		SourceURL:  "https://raw.githubusercontent.com/InternetHealthReport/crux-top-lists-country/main/data/country/" + country + "/" + snapshot + ".csv.gz",
		ImportedAt: importedAt,
		EntryCount: entries,
	}
}

func TestReplaceSNICatalogSnapshotAndSearch(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	importedAt := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	ruEntries := []models.SNICatalogEntry{
		sniCatalogEntry("ru", "www.google.com", 1000),
		sniCatalogEntry("ru", "mail.ru", 1000),
		sniCatalogEntry("ru", "yandex.ru", 10000),
	}
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202611", importedAt, len(ruEntries)), ruEntries); err != nil {
		t.Fatalf("replace ru snapshot: %v", err)
	}
	deEntries := []models.SNICatalogEntry{
		sniCatalogEntry("de", "www.google.com", 10000),
	}
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("de", "202610", importedAt.Add(-time.Hour), len(deEntries)), deEntries); err != nil {
		t.Fatalf("replace de snapshot: %v", err)
	}

	snapshots, err := db.GetSNICatalogSnapshots(ctx)
	if err != nil {
		t.Fatalf("get snapshots: %v", err)
	}
	if len(snapshots) != 2 {
		t.Fatalf("snapshots = %d, want 2", len(snapshots))
	}
	if snapshots[0].Country != "de" || snapshots[1].Country != "ru" {
		t.Fatalf("snapshot order = %s,%s, want de,ru", snapshots[0].Country, snapshots[1].Country)
	}
	ru := snapshots[1]
	if ru.Snapshot != "202611" || ru.EntryCount != 3 || !ru.ImportedAt.Equal(importedAt) {
		t.Fatalf("ru snapshot provenance = %+v", ru)
	}
	if ru.SourceURL != sniCatalogSnapshot("ru", "202611", importedAt, 3).SourceURL {
		t.Fatalf("ru source_url = %q", ru.SourceURL)
	}

	entries, total, err := db.SearchSNICatalog(ctx, "", "ru", 50)
	if err != nil {
		t.Fatalf("search ru: %v", err)
	}
	if total != 3 || len(entries) != 3 {
		t.Fatalf("ru search total=%d len=%d, want 3,3", total, len(entries))
	}
	wantOrder := []string{"mail.ru", "www.google.com", "yandex.ru"}
	for i, want := range wantOrder {
		if entries[i].Hostname != want {
			t.Fatalf("entry %d hostname = %q, want %q", i, entries[i].Hostname, want)
		}
		if entries[i].Origin != models.SNICatalogOriginForHostname(want) {
			t.Fatalf("entry %d origin = %q", i, entries[i].Origin)
		}
		if entries[i].Country != "ru" || entries[i].Snapshot != "202611" || !entries[i].ImportedAt.Equal(importedAt) {
			t.Fatalf("entry %d provenance = %+v", i, entries[i])
		}
	}
	if entries[0].PopularityBucket != 1000 || entries[2].PopularityBucket != 10000 {
		t.Fatalf("buckets = %d,%d", entries[0].PopularityBucket, entries[2].PopularityBucket)
	}

	// Query matches hostnames, returns each country's own provenance, and the
	// country filter narrows to one list.
	all, total, err := db.SearchSNICatalog(ctx, "google", "", 50)
	if err != nil {
		t.Fatalf("search google: %v", err)
	}
	if total != 2 || len(all) != 2 {
		t.Fatalf("google search total=%d len=%d, want 2,2", total, len(all))
	}
	if all[0].Country != "de" || all[0].PopularityBucket != 10000 || all[1].Country != "ru" || all[1].PopularityBucket != 1000 {
		t.Fatalf("google search results = %+v", all)
	}
	limited, total, err := db.SearchSNICatalog(ctx, "google", "", 1)
	if err != nil {
		t.Fatalf("limited search: %v", err)
	}
	if total != 2 || len(limited) != 1 {
		t.Fatalf("limited search total=%d len=%d, want 2,1", total, len(limited))
	}
	// A non-positive limit falls back to the default page size.
	defaulted, _, err := db.SearchSNICatalog(ctx, "google", "", 0)
	if err != nil {
		t.Fatalf("default-limit search: %v", err)
	}
	if len(defaulted) != 2 {
		t.Fatalf("default-limit search returned %d entries, want 2", len(defaulted))
	}
}

func TestReplaceSNICatalogSnapshotKeepsLastGoodOnFailure(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	importedAt := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	first := []models.SNICatalogEntry{sniCatalogEntry("ru", "first.example", 1000)}
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202611", importedAt, 1), first); err != nil {
		t.Fatalf("initial replace: %v", err)
	}

	// An older snapshot is refused and leaves the stored one untouched.
	older := []models.SNICatalogEntry{sniCatalogEntry("ru", "older.example", 1000)}
	err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202610", importedAt.Add(time.Hour), 1), older)
	if !errors.Is(err, ErrSNICatalogSnapshotRegression) {
		t.Fatalf("older snapshot error = %v, want regression", err)
	}
	assertSNICatalog(t, db, "ru", "202611", importedAt, []string{"first.example"})

	// An empty snapshot is refused.
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202612", importedAt, 0), nil); err == nil {
		t.Fatal("empty snapshot replace succeeded, want refusal")
	}
	assertSNICatalog(t, db, "ru", "202611", importedAt, []string{"first.example"})

	// A write that fails midway rolls back: the duplicate hostname violates the
	// primary key, and neither the old snapshot nor its entries may change.
	broken := []models.SNICatalogEntry{
		sniCatalogEntry("ru", "new.example", 1000),
		sniCatalogEntry("ru", "new.example", 1000),
	}
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202612", importedAt.Add(2*time.Hour), 2), broken); err == nil {
		t.Fatal("duplicate entry replace succeeded, want failure")
	}
	assertSNICatalog(t, db, "ru", "202611", importedAt, []string{"first.example"})

	// Re-importing the same snapshot is allowed and replaces entries atomically.
	replacement := []models.SNICatalogEntry{
		sniCatalogEntry("ru", "second.example", 10000),
		sniCatalogEntry("ru", "third.example", 100000),
	}
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202611", importedAt.Add(3*time.Hour), 2), replacement); err != nil {
		t.Fatalf("same-snapshot replace: %v", err)
	}
	assertSNICatalog(t, db, "ru", "202611", importedAt.Add(3*time.Hour), []string{"second.example", "third.example"})
}

func assertSNICatalog(t *testing.T, db *DB, country, snapshot string, importedAt time.Time, hosts []string) {
	t.Helper()
	ctx := context.Background()
	snapshots, err := db.GetSNICatalogSnapshots(ctx)
	if err != nil {
		t.Fatalf("get snapshots: %v", err)
	}
	if len(snapshots) != 1 || snapshots[0].Country != country || snapshots[0].Snapshot != snapshot ||
		snapshots[0].EntryCount != len(hosts) || !snapshots[0].ImportedAt.Equal(importedAt) {
		t.Fatalf("snapshots = %+v, want %s/%s count=%d imported_at=%s", snapshots, country, snapshot, len(hosts), importedAt)
	}
	entries, total, err := db.SearchSNICatalog(ctx, "", country, 50)
	if err != nil {
		t.Fatalf("search after failure: %v", err)
	}
	if total != len(hosts) || len(entries) != len(hosts) {
		t.Fatalf("entries after failure total=%d len=%d, want %d", total, len(entries), len(hosts))
	}
	got := make(map[string]bool, len(entries))
	for _, entry := range entries {
		got[entry.Hostname] = true
	}
	for _, host := range hosts {
		if !got[host] {
			t.Fatalf("host %q missing from catalog after failure; got %v", host, got)
		}
	}
}

func TestSNICatalogTablesAreCreatedOnExistingDatabase(t *testing.T) {
	db, secretKey := setupTestDB(t)
	ctx := context.Background()
	path := db.dbPath

	if _, err := db.ExecContext(ctx, "DROP TABLE sni_catalog_entries"); err != nil {
		t.Fatalf("drop entries table: %v", err)
	}
	if _, err := db.ExecContext(ctx, "DROP TABLE sni_catalog_snapshots"); err != nil {
		t.Fatalf("drop snapshots table: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close test db: %v", err)
	}

	reopened, err := Open(path, secretKey)
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	if _, err := reopened.GetSNICatalogSnapshots(ctx); err != nil {
		t.Fatalf("snapshots read after upgrade path: %v", err)
	}
	entries := []models.SNICatalogEntry{sniCatalogEntry("ru", "upgrade.example", 1000)}
	if err := reopened.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202611", time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC), 1), entries); err != nil {
		t.Fatalf("catalog write after upgrade path: %v", err)
	}
}
