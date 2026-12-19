package database

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func testEvidenceScope(serverID int64, profile, host, network string) models.SNIEvidenceScope {
	return models.SNIEvidenceScope{ServerID: serverID, EngineProfile: profile, DeploymentHost: host, NetworkContext: network}
}

func testEvidenceRecord(domain string, now time.Time) models.SNIEvidenceRecord {
	median, minMS, maxMS := int64(20), int64(10), int64(30)
	chain := 1200
	return models.SNIEvidenceRecord{
		Domain:              domain,
		Status:              "ok",
		Compatibility:       "compatible",
		ResolvedIPs:         []string{"198.51.100.10", "198.51.100.11"},
		TLS13:               true,
		Curve:               "X25519",
		X25519:              true,
		ALPN:                "h2",
		ALPNH2:              true,
		NegotiationMeasured: true,
		CertChainBytes:      &chain,
		ObservationCount:    3,
		SuccessCount:        3,
		SuccessRate:         1,
		MedianMS:            &median,
		MinMS:               &minMS,
		MaxMS:               &maxMS,
		MeasuredAt:          now,
		ObservedAt:          now,
		ExpiresAt:           now.Add(models.SNIEvidenceTTL),
	}
}

func TestSNIEvidenceCacheRoundTripAndScopeSeparation(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	scopeA := testEvidenceScope(1, "legacy", "192.0.2.10", "ctx-a")
	scopeB := testEvidenceScope(2, "legacy", "192.0.2.10", "ctx-a")
	scopeC := testEvidenceScope(1, "modern_pq", "192.0.2.10", "ctx-a")
	scopeD := testEvidenceScope(1, "legacy", "192.0.2.20", "ctx-a")
	scopeE := testEvidenceScope(1, "legacy", "192.0.2.10", "ctx-b")

	record := testEvidenceRecord("candidate.example.test", now)
	record.PQCapable = nil
	for _, scope := range []models.SNIEvidenceScope{scopeA, scopeB, scopeC, scopeD, scopeE} {
		domain := "candidate.example.test"
		if scope != scopeA {
			domain = "other-scope.example.test"
		}
		if err := db.ReplaceSNIEvidence(ctx, scope, []models.SNIEvidenceRecord{testEvidenceRecord(domain, now)}, now); err != nil {
			t.Fatalf("replace %+v: %v", scope, err)
		}
	}

	records, err := db.GetSNIEvidence(ctx, scopeA, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("get scopeA: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("scopeA records = %d, want 1", len(records))
	}
	got := records[0]
	if got.Domain != "candidate.example.test" || got.Status != "ok" || got.Compatibility != "compatible" ||
		len(got.ResolvedIPs) != 2 || got.ResolvedIPs[0] != "198.51.100.10" || got.ResolvedIPs[1] != "198.51.100.11" ||
		!got.TLS13 || !got.X25519 || got.Curve != "X25519" || got.ALPN != "h2" || !got.ALPNH2 || !got.NegotiationMeasured ||
		got.CertChainBytes == nil || *got.CertChainBytes != 1200 ||
		got.ObservationCount != 3 || got.SuccessCount != 3 || got.SuccessRate != 1 ||
		got.MedianMS == nil || *got.MedianMS != 20 || got.MinMS == nil || *got.MinMS != 10 || got.MaxMS == nil || *got.MaxMS != 30 ||
		!got.MeasuredAt.Equal(now) || !got.ObservedAt.Equal(now) || !got.ExpiresAt.Equal(now.Add(models.SNIEvidenceTTL)) {
		t.Fatalf("round-tripped record = %+v", got)
	}
	if got.Stale {
		t.Fatal("fresh record marked stale")
	}
}

func TestSNIEvidenceCacheExpiryMarksStaleAndPrunesExpired(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	scope := testEvidenceScope(1, "legacy", "192.0.2.10", "ctx-a")
	if err := db.ReplaceSNIEvidence(ctx, scope, []models.SNIEvidenceRecord{testEvidenceRecord("candidate.example.test", now)}, now); err != nil {
		t.Fatalf("replace: %v", err)
	}

	fresh, err := db.GetSNIEvidence(ctx, scope, now.Add(models.SNIEvidenceTTL-time.Second))
	if err != nil || len(fresh) != 1 || fresh[0].Stale {
		t.Fatalf("fresh read = %+v err=%v, want one non-stale record", fresh, err)
	}
	stale, err := db.GetSNIEvidence(ctx, scope, now.Add(models.SNIEvidenceTTL))
	if err != nil || len(stale) != 1 || !stale[0].Stale {
		t.Fatalf("stale read = %+v err=%v, want one stale record", stale, err)
	}

	// Any later write prunes globally expired rows (bounded retention).
	later := now.Add(models.SNIEvidenceTTL + time.Minute)
	other := testEvidenceScope(2, "legacy", "192.0.2.20", "ctx-a")
	if err := db.ReplaceSNIEvidence(ctx, other, []models.SNIEvidenceRecord{testEvidenceRecord("later.example.test", later)}, later); err != nil {
		t.Fatalf("later replace: %v", err)
	}
	rows, err := db.SQLDB().QueryContext(ctx, `SELECT COUNT(*) FROM sni_evidence_cache WHERE server_id = 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var count int
	if !rows.Next() {
		t.Fatal("count query returned no row")
	}
	if err := rows.Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expired rows remaining = %d, want pruned", count)
	}
}

func TestSNIEvidenceCacheReplaceClearsPreviousScopePositives(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	scope := testEvidenceScope(1, "legacy", "192.0.2.10", "ctx-a")
	if err := db.ReplaceSNIEvidence(ctx, scope, []models.SNIEvidenceRecord{
		testEvidenceRecord("a.example.test", now),
		testEvidenceRecord("b.example.test", now),
	}, now); err != nil {
		t.Fatalf("initial replace: %v", err)
	}
	if err := db.ReplaceSNIEvidence(ctx, scope, []models.SNIEvidenceRecord{testEvidenceRecord("b.example.test", now)}, now); err != nil {
		t.Fatalf("second replace: %v", err)
	}
	records, err := db.GetSNIEvidence(ctx, scope, now)
	if err != nil || len(records) != 1 || records[0].Domain != "b.example.test" {
		t.Fatalf("after replace = %+v err=%v, want only b.example.test", records, err)
	}
	// An empty replacement clears the scope: a scan with no eligible candidate
	// must not leave an older positive behind.
	if err := db.ReplaceSNIEvidence(ctx, scope, nil, now); err != nil {
		t.Fatalf("empty replace: %v", err)
	}
	records, err = db.GetSNIEvidence(ctx, scope, now)
	if err != nil || len(records) != 0 {
		t.Fatalf("after empty replace = %+v err=%v, want none", records, err)
	}
}

func TestSNIEvidenceCacheRejectsUnusableEvidence(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	scope := testEvidenceScope(1, "legacy", "192.0.2.10", "ctx-a")
	if err := db.ReplaceSNIEvidence(ctx, scope, []models.SNIEvidenceRecord{testEvidenceRecord("keep.example.test", now)}, now); err != nil {
		t.Fatalf("seed: %v", err)
	}

	past := now.Add(-time.Minute)
	badRate := testEvidenceRecord("bad.example.test", now)
	badRate.SuccessRate = 0.5
	badMedian := testEvidenceRecord("bad.example.test", now)
	badMedian.MedianMS, badMedian.MinMS, badMedian.MaxMS = nil, nil, nil
	partialMedian := testEvidenceRecord("bad.example.test", now)
	partialMedian.MinMS = nil
	tests := []struct {
		name    string
		records []models.SNIEvidenceRecord
	}{
		{name: "negative status", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.Status = "tls_failed"
			r.Compatibility = "protocol_incompatible"
			return r
		}()}},
		{name: "unknown capability", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.Compatibility = "unknown_capability"
			return r
		}()}},
		{name: "zero observations", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.ObservationCount, r.SuccessCount, r.SuccessRate = 0, 0, 0
			return r
		}()}},
		{name: "zero positive samples", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.SuccessCount, r.SuccessRate = 0, 0
			return r
		}()}},
		{name: "success above observations", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.SuccessCount = 4
			return r
		}()}},
		{name: "inconsistent success rate", records: []models.SNIEvidenceRecord{badRate}},
		{name: "partial durations", records: []models.SNIEvidenceRecord{partialMedian}},
		{name: "median out of bounds", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			out := int64(99)
			r.MedianMS = &out
			return r
		}()}},
		{name: "missing measured_at", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.MeasuredAt = time.Time{}
			return r
		}()}},
		{name: "expiry before observed", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.ExpiresAt = past
			return r
		}()}},
		{name: "expiry beyond bounded ttl", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.ExpiresAt = now.Add(models.SNIEvidenceTTL + time.Minute)
			return r
		}()}},
		{name: "already expired", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", past)
			r.ExpiresAt = past.Add(time.Minute)
			return r
		}()}},
		{name: "empty resolved addresses", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.ResolvedIPs = nil
			return r
		}()}},
		{name: "invalid resolved address", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.ResolvedIPs = []string{"not-an-ip"}
			return r
		}()}},
		{name: "duplicate domain", records: []models.SNIEvidenceRecord{
			testEvidenceRecord("dup.example.test", now), testEvidenceRecord("dup.example.test", now),
		}},
		{name: "empty domain", records: []models.SNIEvidenceRecord{func() models.SNIEvidenceRecord {
			r := testEvidenceRecord("x.example.test", now)
			r.Domain = " "
			return r
		}()}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := db.ReplaceSNIEvidence(ctx, scope, tc.records, now)
			if !errors.Is(err, ErrSNIEvidenceRejected) {
				t.Fatalf("error = %v, want ErrSNIEvidenceRejected", err)
			}
		})
	}

	// The refused writes must not have replaced the previously stored positive.
	records, err := db.GetSNIEvidence(ctx, scope, now)
	if err != nil || len(records) != 1 || records[0].Domain != "keep.example.test" {
		t.Fatalf("stored records after refused writes = %+v err=%v, want original keep.example.test", records, err)
	}
	// A positive observation without a measured duration is still cacheable;
	// it sorts after observed durations when ranked.
	if err := db.ReplaceSNIEvidence(ctx, testEvidenceScope(2, "legacy", "192.0.2.10", "ctx-a"), []models.SNIEvidenceRecord{badMedian}, now); err != nil {
		t.Fatalf("missing-duration positive evidence = %v, want accepted", err)
	}
}

func TestSNIEvidenceCacheRejectsInvalidScopeAndOversizedBatch(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for _, scope := range []models.SNIEvidenceScope{
		{},
		{ServerID: 1, EngineProfile: "", DeploymentHost: "h", NetworkContext: "n"},
		{ServerID: 1, EngineProfile: "legacy", DeploymentHost: " ", NetworkContext: "n"},
		{ServerID: 0, EngineProfile: "legacy", DeploymentHost: "h", NetworkContext: "n"},
	} {
		if err := db.ReplaceSNIEvidence(ctx, scope, nil, now); !errors.Is(err, ErrSNIEvidenceRejected) {
			t.Fatalf("scope %+v error = %v, want ErrSNIEvidenceRejected", scope, err)
		}
		if _, err := db.GetSNIEvidence(ctx, scope, now); !errors.Is(err, ErrSNIEvidenceRejected) {
			t.Fatalf("get scope %+v error = %v, want ErrSNIEvidenceRejected", scope, err)
		}
	}
	scope := testEvidenceScope(1, "legacy", "192.0.2.10", "ctx-a")
	tooMany := make([]models.SNIEvidenceRecord, 0, maxSNIEvidenceRecordsPerScope+1)
	for i := 0; i <= maxSNIEvidenceRecordsPerScope; i++ {
		tooMany = append(tooMany, testEvidenceRecord(
			"d"+string(rune('a'+i%26))+string(rune('a'+i/26))+".example.test", now))
	}
	if err := db.ReplaceSNIEvidence(ctx, scope, tooMany, now); !errors.Is(err, ErrSNIEvidenceRejected) {
		t.Fatalf("oversized batch error = %v, want ErrSNIEvidenceRejected", err)
	}
}
