package dnshost

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	intentFile   = "intent"
	candidateLog = "candidate"
	envFile      = "env"
	failedFile   = "launch_failed"
	maxSmallFile = 4096
)

var revisionPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Intent is the durable admission record for one operation. It is the only
// place the retained request identity lives; the driver keeps the result.
type Intent struct {
	OperationID     string `json:"operation_id"`
	Incarnation     string `json:"incarnation"`
	BaseToken       string `json:"base_token"`
	CandidateSHA256 string `json:"candidate_sha256"`
	ExpectedIPv4    string `json:"expected_ipv4"`
	Length          int    `json:"length"`
	AdmittedAt      string `json:"admitted_at"`
}

// sameRequest compares the full submit intent, including the transport length.
func (i Intent) sameRequest(f Frame) bool {
	return i.sameIdentity(f) && i.Length == f.Length
}

// sameIdentity compares the retained handle fields carried by a receipt read.
func (i Intent) sameIdentity(f Frame) bool {
	return i.OperationID == f.OperationID && i.Incarnation == f.Incarnation &&
		i.BaseToken == f.BaseToken && i.CandidateSHA256 == f.CandidateSHA256 &&
		i.ExpectedIPv4 == f.ExpectedIPv4
}

// Result is the v1 view of one admitted operation.
type Result struct {
	State             string
	Reason            string
	CandidateRevision *string
	VerifiedRevision  *string
	ObservedAt        string
}

// Store is the helper-owned root-only state directory.
type Store struct {
	dir     string
	results string
}

func NewStore(dir, results string) *Store {
	return &Store{dir: dir, results: results}
}

// lock serializes admission against readers. The directory itself is root-only
// and never shared with the SSH account.
func (s *Store) lock(exclusive bool) (func(), error) {
	f, err := os.OpenFile(filepath.Join(s.dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if err := unix.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}, nil
}

func (s *Store) opsDir() string { return filepath.Join(s.dir, "ops") }

// ops lists admitted operation ids. A partially built directory is never named
// as an operation: admission publishes the whole directory by rename.
func (s *Store) ops() ([]string, error) {
	entries, err := os.ReadDir(s.opsDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ops := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && tokenPattern.MatchString(entry.Name()) {
			ops = append(ops, entry.Name())
		}
	}
	sort.Strings(ops)
	return ops, nil
}

func (s *Store) readIntent(op string) (Intent, bool, error) {
	var intent Intent
	raw, err := readSmallFile(filepath.Join(s.opsDir(), op, intentFile))
	if errors.Is(err, os.ErrNotExist) {
		return intent, false, nil
	}
	if err != nil {
		return intent, false, err
	}
	if err := json.Unmarshal(raw, &intent); err != nil || intent.OperationID != op {
		return intent, false, fmt.Errorf("invalid intent record for %s", op)
	}
	return intent, true, nil
}

// admit publishes the complete admission (intent, candidate, unit input) as one
// directory rename, after fsyncing the files and the directory, so a crash
// either leaves no operation or one the boot unit can resolve.
func (s *Store) admit(intent Intent, candidate []byte) error {
	raw, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	return s.publish(intent.OperationID, intent.ExpectedIPv4, raw, candidate)
}

func (s *Store) publish(op, expectedIPv4 string, raw, candidate []byte) error {
	if err := os.MkdirAll(s.opsDir(), 0o700); err != nil {
		return err
	}
	staging := filepath.Join(s.opsDir(), ".staging-"+op)
	if err := os.Mkdir(staging, 0o700); err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := writeAdmission(staging, expectedIPv4, raw, candidate); err != nil {
		return err
	}
	if err := os.Rename(staging, filepath.Join(s.opsDir(), op)); err != nil {
		return err
	}
	if err := syncDir(s.opsDir()); err != nil {
		return err
	}
	published = true
	return nil
}

func writeAdmission(staging, expectedIPv4 string, raw, candidate []byte) error {
	files := []struct {
		name string
		data []byte
	}{
		{intentFile, raw},
		{candidateLog, candidate},
		{envFile, []byte("NEXUS_DNS_EXPECTED_A=" + expectedIPv4 + "\n")},
	}
	for _, file := range files {
		if err := writeSync(filepath.Join(staging, file.name), file.data); err != nil {
			return err
		}
	}
	return syncDir(staging)
}

// markLaunchFailure records that admission committed but the apply unit never
// started, so the receipt reports a host disposition instead of a permanent
// pending.
func (s *Store) markLaunchFailure(op string) error {
	path := filepath.Join(s.opsDir(), op, failedFile)
	return writeSync(path, []byte("the apply unit did not start\n"))
}

// prune removes the staged candidate once the operation is terminal.
func (s *Store) prune(op string) {
	_ = os.Remove(filepath.Join(s.opsDir(), op, candidateLog))
}

// result derives the v1 state of one operation from the driver's own record.
// It never strengthens the driver's claim: a state this mapping does not know
// is an error, not an inferred success.
func (s *Store) result(intent Intent) (Result, error) {
	pending := Result{State: "pending", CandidateRevision: ptr(intent.OperationID), ObservedAt: intent.AdmittedAt}
	record, found, err := s.driverRecord(intent)
	if err != nil {
		return Result{}, err
	}
	if !found {
		if _, statErr := os.Lstat(filepath.Join(s.opsDir(), intent.OperationID, failedFile)); statErr == nil {
			return Result{State: "unresolved", Reason: "recovery_unproven", ObservedAt: intent.AdmittedAt}, nil
		}
		return pending, nil
	}
	return mapDriverState(intent.OperationID, record, pending)
}

// driverRecord reads and validates the driver's own result for this operation.
func (s *Store) driverRecord(intent Intent) (map[string]string, bool, error) {
	op := intent.OperationID
	raw, err := readSmallFile(filepath.Join(s.results, op))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	record := parseKV(raw)
	if record["op_id"] != op {
		return nil, false, fmt.Errorf("driver result %s names another operation", op)
	}
	if record["expected_a"] != intent.ExpectedIPv4 {
		return nil, false, fmt.Errorf("driver result %s names another expectation", op)
	}
	if _, err := time.Parse(time.RFC3339, record["finished"]); err != nil {
		return nil, false, fmt.Errorf("driver result %s has no readable finish time", op)
	}
	return record, true, nil
}

// mapDriverState translates the driver's terminal vocabulary one for one. The
// driver's own predicate is the claim; nothing here upgrades it, and a state
// this mapping does not know is refused rather than inferred.
func mapDriverState(op string, record map[string]string, pending Result) (Result, error) {
	terminal := Result{ObservedAt: record["finished"], CandidateRevision: ptr(op)}
	switch record["state"] {
	case "verified":
		terminal.State, terminal.VerifiedRevision = "verified", ptr(op)
	case "refused_validation":
		terminal.State, terminal.Reason = "refused_validation", "validation"
	case "restored":
		terminal.State, terminal.Reason = "restored", "verification_failed"
		terminal.VerifiedRevision = predecessorRevision(record["predecessor"])
	case "unresolved", "internal":
		terminal.State, terminal.Reason = "unresolved", "recovery_unproven"
	case "pending":
		pending.ObservedAt = record["finished"]
		return pending, nil
	default:
		return Result{}, fmt.Errorf("driver result %s has an unknown state", op)
	}
	return terminal, nil
}

func predecessorRevision(predecessor string) *string {
	revision, ok := strings.CutPrefix(predecessor, "op:")
	if !ok || !revisionPattern.MatchString(revision) {
		return nil
	}
	return ptr(revision)
}

func ptr(value string) *string { return &value }

func parseKV(raw []byte) map[string]string {
	record := make(map[string]string, 6)
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			record[key] = value
		}
	}
	return record
}

func readSmallFile(path string) ([]byte, error) { // #nosec G304 -- root-owned state path built from a validated hex operation id
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Size() > maxSmallFile || stat.Nlink != 1 {
		return nil, fmt.Errorf("unsafe record %s", filepath.Base(path))
	}
	buf := make([]byte, info.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeSync(path string, data []byte) error { // #nosec G304 -- root-owned state path built from a validated hex operation id
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func syncDir(path string) error { // #nosec G304 -- root-owned state path built from a validated hex operation id
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
