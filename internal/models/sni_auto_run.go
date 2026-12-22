package models

import "time"

// Automatic Find Best SNIs run limits. They are defined once here so the
// handler, the persisted run state and the tests all enforce the same budget
// instead of restating it per layer.
const (
	// SNIAutoBatchSize is the most candidates one request may check.
	SNIAutoBatchSize = 10
	// SNIAutoMaxBatches is the most checked batches one automatic run allows.
	SNIAutoMaxBatches = 10
	// SNIAutoMaxCandidates is the whole-run candidate budget.
	SNIAutoMaxCandidates = SNIAutoBatchSize * SNIAutoMaxBatches
	// SNIAutoRunTTL bounds how long an unused automatic run remains valid.
	SNIAutoRunTTL = 30 * time.Minute
	// SNIAutoRunLease bounds how long one in-flight continuation holds its
	// reserved batch before another request may recover and release it.
	SNIAutoRunLease = 4 * time.Minute
	// SNIAutoMaxActiveRunsPerServer bounds retained runs kept per server;
	// a new run prunes the oldest inactive rows when it starts and is refused
	// while five retained rows still have unexpired lease protection.
	SNIAutoMaxActiveRunsPerServer = 5
)

// SNIAutoScanRun is the server-issued state of one automatic Find Best SNIs
// run. The server owns the attempted set and batch count: continuation
// requests name RunID only and cannot supply or extend this budget.
type SNIAutoScanRun struct {
	RunID      string
	ServerID   int64
	Country    string
	Attempted  []string
	Batches    int
	CreatedAt  time.Time
	LastUsedAt time.Time
}
