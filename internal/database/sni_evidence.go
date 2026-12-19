package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	maxSNIEvidenceRecordsPerScope = 32
	maxCachedObservations         = 64
	sniEvidenceCompatibleClass    = "compatible"
	sniEvidenceOKStatus           = "ok"
)

// ErrSNIEvidenceRejected reports evidence the bounded cache refuses to persist:
// non-positive, partial, unvalidated, already stale or out-of-bounds input.
var ErrSNIEvidenceRejected = errors.New("sni evidence cache rejected the record")

// ReplaceSNIEvidence atomically replaces one exact scope's cached evidence with
// the supplied positively validated records. Existing rows for the same scope
// are cleared first, so a scan that no longer validates a candidate cannot
// leave an older positive behind. Expired rows across all scopes are pruned in
// the same transaction (bounded retention). An empty record list clears the
// scope, which is how a scan with no eligible candidate invalidates old
// positives.
func (d *DB) ReplaceSNIEvidence(ctx context.Context, scope models.SNIEvidenceScope, records []models.SNIEvidenceRecord, now time.Time) error {
	now = now.UTC()
	if err := validateSNIEvidenceScope(scope); err != nil {
		return err
	}
	if len(records) > maxSNIEvidenceRecordsPerScope {
		return fmt.Errorf("%w: too many records for one scope (%d > %d)", ErrSNIEvidenceRejected, len(records), maxSNIEvidenceRecordsPerScope)
	}
	normalized, err := validateSNIEvidenceRecords(records, now)
	if err != nil {
		return err
	}
	return d.WithTransaction(ctx, func(tx *sql.Tx) error {
		if err := pruneExpiredSNIEvidence(ctx, tx, now); err != nil {
			return err
		}
		if err := deleteSNIEvidenceScope(ctx, tx, scope); err != nil {
			return err
		}
		for index := range records {
			if err := insertSNIEvidenceRecord(ctx, tx, scope, records[index], normalized[index]); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetSNIEvidence returns every cached record of one exact scope. The scope key
// includes server, engine profile, deployment host and scan/resolver network
// context, so another server's, profile's or context's evidence is never
// returned. Records past expires_at are returned with Stale set; callers must
// not present them as a recommendation or use them to authorize deployment.
func (d *DB) GetSNIEvidence(ctx context.Context, scope models.SNIEvidenceScope, now time.Time) ([]models.SNIEvidenceRecord, error) {
	if err := validateSNIEvidenceScope(scope); err != nil {
		return nil, err
	}
	now = now.UTC()

	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.sqlDB.QueryContext(ctx,
		`SELECT domain, status, compatibility, resolved_ips, tls13, curve, x25519, alpn, alpn_h2,
		        negotiation_measured, cert_chain_bytes, pq_capable, group_unobserved,
		        observation_count, success_count, success_rate, median_ms, min_ms, max_ms,
		        measured_at, observed_at, expires_at
		 FROM sni_evidence_cache
		 WHERE server_id = ? AND engine_profile = ? AND deployment_host = ? AND network_context = ?
		 ORDER BY domain ASC`,
		scope.ServerID, scope.EngineProfile, scope.DeploymentHost, scope.NetworkContext)
	if err != nil {
		return nil, fmt.Errorf("sni evidence cache: read scope: %w", err)
	}
	defer func() { _ = rows.Close() }()

	records := make([]models.SNIEvidenceRecord, 0)
	for rows.Next() {
		record, scanErr := scanSNIEvidenceRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		record.Stale = !record.ExpiresAt.After(now)
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sni evidence cache: iterate scope: %w", err)
	}
	return records, nil
}

func validateSNIEvidenceScope(scope models.SNIEvidenceScope) error {
	if scope.ServerID <= 0 {
		return fmt.Errorf("%w: scope needs a positive server id", ErrSNIEvidenceRejected)
	}
	if strings.TrimSpace(scope.EngineProfile) == "" ||
		strings.TrimSpace(scope.DeploymentHost) == "" ||
		strings.TrimSpace(scope.NetworkContext) == "" {
		return fmt.Errorf("%w: scope needs engine profile, deployment host and network context", ErrSNIEvidenceRejected)
	}
	return nil
}

// validateSNIEvidenceRecords checks every record against the persisted
// positive-evidence contract and returns the canonical resolved address list
// per record. It refuses the whole write if any record is unsuitable.
func validateSNIEvidenceRecords(records []models.SNIEvidenceRecord, now time.Time) ([][]string, error) {
	normalized := make([][]string, len(records))
	seen := make(map[string]struct{}, len(records))
	for index := range records {
		record := records[index]
		if _, duplicate := seen[record.Domain]; duplicate {
			return nil, fmt.Errorf("%w: duplicate domain %q", ErrSNIEvidenceRejected, record.Domain)
		}
		seen[record.Domain] = struct{}{}
		if err := validateSNIEvidenceRecord(record, now); err != nil {
			return nil, fmt.Errorf("%w: record %d (%s): %v", ErrSNIEvidenceRejected, index, record.Domain, err)
		}
		ips, err := canonicalEvidenceIPStrings(record.ResolvedIPs)
		if err != nil {
			return nil, fmt.Errorf("%w: record %d (%s): %v", ErrSNIEvidenceRejected, index, record.Domain, err)
		}
		normalized[index] = ips
	}
	return normalized, nil
}

func validateSNIEvidenceRecord(record models.SNIEvidenceRecord, now time.Time) error {
	if strings.TrimSpace(record.Domain) == "" {
		return errors.New("domain is required")
	}
	if record.Status != sniEvidenceOKStatus || record.Compatibility != sniEvidenceCompatibleClass {
		return fmt.Errorf("only compatible positive evidence can be cached (status=%q compatibility=%q)", record.Status, record.Compatibility)
	}
	if err := validateSNIEvidenceSample(record); err != nil {
		return err
	}
	if err := validateSNIEvidenceTimestamps(record, now); err != nil {
		return err
	}
	return validateSNIEvidenceDurations(record)
}

func validateSNIEvidenceSample(record models.SNIEvidenceRecord) error {
	if record.ObservationCount < 1 || record.ObservationCount > maxCachedObservations {
		return fmt.Errorf("observation count %d out of bounds", record.ObservationCount)
	}
	if record.SuccessCount < 1 || record.SuccessCount > record.ObservationCount {
		return fmt.Errorf("success count %d out of bounds for %d observations", record.SuccessCount, record.ObservationCount)
	}
	expected := float64(record.SuccessCount) / float64(record.ObservationCount)
	if record.SuccessRate <= 0 || record.SuccessRate > 1 || math.Abs(record.SuccessRate-expected) > 1e-9 {
		return fmt.Errorf("success rate %v does not match %d/%d", record.SuccessRate, record.SuccessCount, record.ObservationCount)
	}
	return nil
}

func validateSNIEvidenceTimestamps(record models.SNIEvidenceRecord, now time.Time) error {
	if record.MeasuredAt.IsZero() {
		return errors.New("measured_at is required")
	}
	if record.ObservedAt.IsZero() || record.ExpiresAt.IsZero() {
		return errors.New("observed_at and expires_at are required")
	}
	if !record.ExpiresAt.After(record.ObservedAt) {
		return errors.New("expires_at must follow observed_at")
	}
	if record.ExpiresAt.Sub(record.ObservedAt) > models.SNIEvidenceTTL {
		return fmt.Errorf("evidence lifetime exceeds the bounded %s expiry", models.SNIEvidenceTTL)
	}
	if !record.ExpiresAt.After(now) {
		return errors.New("already stale evidence cannot be cached")
	}
	return nil
}

func validateSNIEvidenceDurations(record models.SNIEvidenceRecord) error {
	present := countPresentEvidenceDurations(record)
	if present == 0 {
		return nil
	}
	if present != 3 {
		return errors.New("median, min and max durations must be present together")
	}
	median, minMS, maxMS := *record.MedianMS, *record.MinMS, *record.MaxMS
	if !orderedEvidenceDurations(median, minMS, maxMS) {
		return fmt.Errorf("inconsistent observed durations median=%d min=%d max=%d", median, minMS, maxMS)
	}
	return nil
}

func countPresentEvidenceDurations(record models.SNIEvidenceRecord) int {
	count := 0
	if record.MedianMS != nil {
		count++
	}
	if record.MinMS != nil {
		count++
	}
	if record.MaxMS != nil {
		count++
	}
	return count
}

func orderedEvidenceDurations(median, minMS, maxMS int64) bool {
	if minMS < 0 {
		return false
	}
	if median < minMS {
		return false
	}
	return maxMS >= median
}

func canonicalEvidenceIPStrings(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("resolved address set is empty")
	}
	seen := make(map[netip.Addr]struct{}, len(raw))
	addrs := make([]netip.Addr, 0, len(raw))
	for _, entry := range raw {
		address, err := netip.ParseAddr(strings.TrimSpace(entry))
		if err != nil {
			return nil, fmt.Errorf("invalid resolved address %q", entry)
		}
		address = address.Unmap()
		if _, duplicate := seen[address]; duplicate {
			continue
		}
		seen[address] = struct{}{}
		addrs = append(addrs, address)
	}
	if len(addrs) == 0 {
		return nil, errors.New("resolved address set is empty")
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Compare(addrs[j]) < 0 })
	out := make([]string, 0, len(addrs))
	for _, address := range addrs {
		out = append(out, address.String())
	}
	return out, nil
}

func pruneExpiredSNIEvidence(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sni_evidence_cache WHERE expires_at <= ?`, formatEvidenceTime(now)); err != nil {
		return fmt.Errorf("sni evidence cache: prune expired rows: %w", err)
	}
	return nil
}

func deleteSNIEvidenceScope(ctx context.Context, tx *sql.Tx, scope models.SNIEvidenceScope) error {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sni_evidence_cache
		 WHERE server_id = ? AND engine_profile = ? AND deployment_host = ? AND network_context = ?`,
		scope.ServerID, scope.EngineProfile, scope.DeploymentHost, scope.NetworkContext); err != nil {
		return fmt.Errorf("sni evidence cache: clear scope: %w", err)
	}
	return nil
}

func insertSNIEvidenceRecord(ctx context.Context, tx *sql.Tx, scope models.SNIEvidenceScope, record models.SNIEvidenceRecord, resolvedIPs []string) error {
	resolvedJSON, err := json.Marshal(resolvedIPs)
	if err != nil {
		return fmt.Errorf("sni evidence cache: encode resolved addresses: %w", err)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO sni_evidence_cache (
			server_id, engine_profile, deployment_host, network_context, domain,
			status, compatibility, resolved_ips, tls13, curve, x25519, alpn, alpn_h2, negotiation_measured,
			cert_chain_bytes, pq_capable, group_unobserved, observation_count, success_count,
			success_rate, median_ms, min_ms, max_ms, measured_at, observed_at, expires_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scope.ServerID, scope.EngineProfile, scope.DeploymentHost, scope.NetworkContext, record.Domain,
		record.Status, record.Compatibility, string(resolvedJSON), boolToInt(record.TLS13), record.Curve,
		boolToInt(record.X25519), record.ALPN,
		boolToInt(record.ALPNH2), boolToInt(record.NegotiationMeasured),
		nullableIntValue(record.CertChainBytes), nullableBoolValue(record.PQCapable), boolToInt(record.GroupUnobserved),
		record.ObservationCount, record.SuccessCount, record.SuccessRate,
		nullableInt64Value(record.MedianMS), nullableInt64Value(record.MinMS), nullableInt64Value(record.MaxMS),
		formatEvidenceTime(record.MeasuredAt), formatEvidenceTime(record.ObservedAt), formatEvidenceTime(record.ExpiresAt),
	)
	if err != nil {
		return fmt.Errorf("sni evidence cache: insert %s: %w", record.Domain, err)
	}
	return nil
}

func scanSNIEvidenceRow(rows *sql.Rows) (models.SNIEvidenceRecord, error) {
	var (
		record                                                      models.SNIEvidenceRecord
		resolvedJSON                                                string
		tls13, x25519, alpnH2, negotiationMeasured, groupUnobserved int
		certChainBytes, pqCapable, medianMS, minMS, maxMS           sql.NullInt64
		measuredAt, observedAt, expiresAt                           string
	)
	if err := rows.Scan(
		&record.Domain, &record.Status, &record.Compatibility, &resolvedJSON,
		&tls13, &record.Curve, &x25519, &record.ALPN, &alpnH2, &negotiationMeasured,
		&certChainBytes, &pqCapable, &groupUnobserved,
		&record.ObservationCount, &record.SuccessCount, &record.SuccessRate,
		&medianMS, &minMS, &maxMS,
		&measuredAt, &observedAt, &expiresAt,
	); err != nil {
		return models.SNIEvidenceRecord{}, fmt.Errorf("sni evidence cache: scan row: %w", err)
	}
	if err := json.Unmarshal([]byte(resolvedJSON), &record.ResolvedIPs); err != nil {
		return models.SNIEvidenceRecord{}, fmt.Errorf("sni evidence cache: decode resolved addresses: %w", err)
	}
	record.TLS13 = tls13 != 0
	record.X25519 = x25519 != 0
	record.ALPNH2 = alpnH2 != 0
	record.NegotiationMeasured = negotiationMeasured != 0
	record.GroupUnobserved = groupUnobserved != 0
	record.CertChainBytes = nullableIntFromSQL(certChainBytes)
	record.PQCapable = nullableBoolFromSQL(pqCapable)
	record.MedianMS = nullableInt64FromSQL(medianMS)
	record.MinMS = nullableInt64FromSQL(minMS)
	record.MaxMS = nullableInt64FromSQL(maxMS)
	record.MeasuredAt = parseTime(measuredAt)
	record.ObservedAt = parseTime(observedAt)
	record.ExpiresAt = parseTime(expiresAt)
	return record, nil
}

func formatEvidenceTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func nullableIntValue(value *int) any {
	if value == nil {
		return nil
	}
	return *value
}

func nullableBoolValue(value *bool) any {
	if value == nil {
		return nil
	}
	return boolToInt(*value)
}

func nullableInt64Value(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func nullableIntFromSQL(value sql.NullInt64) *int {
	if !value.Valid {
		return nil
	}
	intValue := int(value.Int64)
	return &intValue
}

func nullableBoolFromSQL(value sql.NullInt64) *bool {
	if !value.Valid {
		return nil
	}
	boolValue := value.Int64 != 0
	return &boolValue
}

func nullableInt64FromSQL(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	int64Value := value.Int64
	return &int64Value
}
