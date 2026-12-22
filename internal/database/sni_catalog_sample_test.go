package database

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func seedSampleCatalog(t *testing.T, db *DB) []string {
	t.Helper()
	ctx := context.Background()
	hosts := make([]string, 0, 25)
	entries := make([]models.SNICatalogEntry, 0, 25)
	for i := 0; i < 25; i++ {
		host := fmt.Sprintf("host%02d.example", i)
		hosts = append(hosts, host)
		entries = append(entries, sniCatalogEntry("ru", host, 1000))
	}
	importedAt := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("ru", "202611", importedAt, len(entries)), entries); err != nil {
		t.Fatalf("seed ru sample catalog: %v", err)
	}
	other := []models.SNICatalogEntry{sniCatalogEntry("de", "other.example", 1000)}
	if err := db.ReplaceSNICatalogSnapshot(ctx, sniCatalogSnapshot("de", "202611", importedAt, 1), other); err != nil {
		t.Fatalf("seed de sample catalog: %v", err)
	}
	return hosts
}

func TestSampleSNICountryCatalogCandidates(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	hosts := seedSampleCatalog(t, db)
	inCountry := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		inCountry[host] = true
	}

	first, available, err := db.SampleSNICountryCatalogCandidates(ctx, "ru", nil, 10)
	if err != nil {
		t.Fatalf("sample ru: %v", err)
	}
	if available != 25 || len(first) != 10 {
		t.Fatalf("first sample available=%d len=%d, want 25/10", available, len(first))
	}
	seen := make(map[string]bool, len(first))
	for _, host := range first {
		if !inCountry[host] || host == "other.example" {
			t.Fatalf("sampled host %q is not a ru catalog entry", host)
		}
		if seen[host] {
			t.Fatalf("sample repeated host %q", host)
		}
		seen[host] = true
	}

	// Excluding already checked hostnames removes them from the pool and the
	// available count while leaving every other candidate eligible.
	second, available, err := db.SampleSNICountryCatalogCandidates(ctx, "ru", first, 10)
	if err != nil {
		t.Fatalf("second sample: %v", err)
	}
	if available != 15 || len(second) != 10 {
		t.Fatalf("second sample available=%d len=%d, want 15/10", available, len(second))
	}
	for _, host := range second {
		if seen[host] {
			t.Fatalf("second sample retried %q from the first batch", host)
		}
		if !inCountry[host] {
			t.Fatalf("second sample host %q is not a ru catalog entry", host)
		}
		seen[host] = true
	}

	third, available, err := db.SampleSNICountryCatalogCandidates(ctx, "ru", append(append([]string{}, first...), second...), 10)
	if err != nil {
		t.Fatalf("third sample: %v", err)
	}
	if available != 5 || len(third) != 5 {
		t.Fatalf("third sample available=%d len=%d, want 5/5", available, len(third))
	}
	for _, host := range third {
		if seen[host] {
			t.Fatalf("third sample retried %q", host)
		}
	}

	exhausted, available, err := db.SampleSNICountryCatalogCandidates(ctx, "ru", hosts, 10)
	if err != nil {
		t.Fatalf("exhausted sample: %v", err)
	}
	if available != 0 || len(exhausted) != 0 {
		t.Fatalf("exhausted sample available=%d len=%d, want 0/0", available, len(exhausted))
	}

	// A hostname outside the country pool is ignored by the exclusion filter.
	crossCountry, available, err := db.SampleSNICountryCatalogCandidates(ctx, "ru", []string{"other.example"}, 25)
	if err != nil {
		t.Fatalf("cross-country exclude sample: %v", err)
	}
	if available != 25 || len(crossCountry) != 25 {
		t.Fatalf("cross-country exclude sample available=%d len=%d, want 25/25", available, len(crossCountry))
	}

	// Unknown country and a non-positive limit are empty reads, not errors.
	none, available, err := db.SampleSNICountryCatalogCandidates(ctx, "zz", nil, 10)
	if err != nil || available != 0 || len(none) != 0 {
		t.Fatalf("unknown country sample = %v available %d err %v", none, available, err)
	}
	zero, available, err := db.SampleSNICountryCatalogCandidates(ctx, "ru", nil, 0)
	if err != nil || available != 25 || len(zero) != 0 {
		t.Fatalf("zero-limit sample = %v available %d err %v", zero, available, err)
	}
}

func TestSampleSNICountryCatalogCandidatesIsRandom(t *testing.T) {
	db, _ := setupTestDB(t)
	seedSampleCatalog(t, db)
	ctx := context.Background()
	var reference []string
	distinct := false
	for draw := 0; draw < 5; draw++ {
		hostnames, _, err := db.SampleSNICountryCatalogCandidates(ctx, "ru", nil, 10)
		if err != nil {
			t.Fatalf("draw %d: %v", draw, err)
		}
		if len(hostnames) != 10 {
			t.Fatalf("draw %d len = %d, want 10", draw, len(hostnames))
		}
		if draw == 0 {
			reference = hostnames
			continue
		}
		for i, host := range hostnames {
			if host != reference[i] {
				distinct = true
			}
		}
	}
	if !distinct {
		t.Fatalf("five independent 10-of-25 draws returned the identical sample %v; the selection is not random", reference)
	}
}
