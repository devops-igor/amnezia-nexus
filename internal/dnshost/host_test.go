package dnshost

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	testIncarnation = "11111111111111111111111111111111"
	testToken       = "22222222222222222222222222222222"
	testRequest     = "0123456789abcdef0123456789abcdef"
	testOperation   = "fedcba9876543210fedcba9876543210"
	testOtherOp     = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
	testExpected    = "203.0.113.7"
	testCandidate   = "server:\n    local-data: \"poc.nexus.test. A 203.0.113.7\"\n"
	testFinish      = "2026-12-12T18:00:00Z"
)

type launchCall struct {
	op, ip, candidate, env string
	candidateBody          []byte
}

// fakeLauncher is the controlled double: it records the admitted operation and
// never touches a resolver.
type fakeLauncher struct {
	calls []launchCall
	err   error
}

func (f *fakeLauncher) Start(op, expectedIPv4, candidatePath, envPath string) error {
	call := launchCall{op: op, ip: expectedIPv4, candidate: candidatePath, env: envPath}
	call.candidateBody, _ = os.ReadFile(candidatePath)
	f.calls = append(f.calls, call)
	return f.err
}

func newHost(t *testing.T) (*Host, *fakeLauncher, string) {
	t.Helper()
	root := t.TempDir()
	state, results := filepath.Join(root, "state"), filepath.Join(root, "results")
	for _, dir := range []string{state, results} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	launch := &fakeLauncher{}
	h, err := NewHost(Config{
		Incarnation: testIncarnation, BaseToken: testToken, GrantUser: "pilot", GrantUID: 1000,
		StateDir: state, ResultsDir: results,
	}, launch)
	if err != nil {
		t.Fatal(err)
	}
	return h, launch, results
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func submitFrame(request, op, base, candidate string) string {
	return submitFrameFor(testIncarnation, request, op, base, testExpected, candidate)
}

func submitFrameFor(incarnation, request, op, base, ip, candidate string) string {
	body := []byte(candidate)
	return fmt.Sprintf("NEXUS-DNS/1 submit %s %s %s %s %s %s %d\n%s",
		request, incarnation, op, base, digest(body), ip, len(body), candidate)
}

func receiptFrame(request, op, base, candidate string) string {
	return receiptFrameFor(testIncarnation, request, op, base, testExpected, candidate)
}

func receiptFrameFor(incarnation, request, op, base, ip, candidate string) string {
	return fmt.Sprintf("NEXUS-DNS/1 receipt %s %s %s %s %s %s\n",
		request, incarnation, op, base, digest([]byte(candidate)), ip)
}

type served struct {
	reply map[string]any
	code  int
	err   string
}

func serve(t *testing.T, h *Host, frame string) served {
	t.Helper()
	var out, errOut bytes.Buffer
	code := h.Serve(strings.NewReader(frame), &out, &errOut)
	result := served{code: code, err: errOut.String()}
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &result.reply); err != nil {
			t.Fatalf("reply is not one JSON object: %v: %q", err, out.String())
		}
	} else if code == 0 {
		t.Fatalf("exit 0 without a reply")
	}
	return result
}

func wantResult(t *testing.T, got served, field, value string) {
	t.Helper()
	if got.code != 0 {
		t.Fatalf("exit %d want 0: %s", got.code, got.err)
	}
	if got.reply[field] != value {
		t.Fatalf("%s = %v want %s (%v)", field, got.reply[field], value, got.reply)
	}
}

func writeResult(t *testing.T, results, op, state string, extra map[string]string) {
	t.Helper()
	fields := map[string]string{
		"op_id": op, "state": state, "reason": "", "expected_a": testExpected,
		"predecessor": "op:" + testOtherOp, "finished": testFinish,
	}
	for key, value := range extra {
		fields[key] = value
	}
	lines := []string{"op_id", "state", "reason", "expected_a", "predecessor", "finished"}
	var body strings.Builder
	for _, key := range lines {
		fmt.Fprintf(&body, "%s=%s\n", key, fields[key])
	}
	if err := os.WriteFile(filepath.Join(results, op), []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadFrameSubmitAndReceipt(t *testing.T) {
	frame, err := ReadFrame(strings.NewReader(submitFrame(testRequest, testOperation, testToken, testCandidate)))
	if err != nil {
		t.Fatal(err)
	}
	if frame.Kind != "submit" || frame.OperationID != testOperation || string(frame.Candidate) != testCandidate ||
		frame.Length != len(testCandidate) || frame.CandidateSHA256 != digest([]byte(testCandidate)) {
		t.Fatalf("submit frame = %+v", frame)
	}
	frame, err = ReadFrame(strings.NewReader(receiptFrame(testRequest, testOperation, testToken, testCandidate)))
	if err != nil || frame.Kind != "receipt" || frame.Length != 0 || len(frame.Candidate) != 0 {
		t.Fatalf("receipt frame = %+v err=%v", frame, err)
	}
}

func TestReadFrameRefusals(t *testing.T) {
	valid := submitFrame(testRequest, testOperation, testToken, testCandidate)
	header, body, _ := strings.Cut(valid, "\n")
	receipt := receiptFrame(testRequest, testOperation, testToken, testCandidate)
	cases := map[string]string{
		"unknown version":       strings.Replace(valid, "NEXUS-DNS/1", "NEXUS-DNS/2", 1),
		"unknown kind":          strings.Replace(valid, " submit ", " replace ", 1),
		"missing field":         strings.Replace(valid, " "+testExpected+" ", " ", 1),
		"extra field":           strings.Replace(valid, " "+testExpected+" ", " "+testExpected+" 203.0.113.8 ", 1),
		"double space":          strings.Replace(valid, " submit ", "  submit ", 1),
		"uppercase token":       strings.Replace(valid, testRequest, strings.ToUpper(testRequest), 1),
		"request is operation":  strings.Replace(valid, " "+testRequest+" ", " "+testOperation+" ", 1),
		"non-canonical ipv4":    strings.Replace(valid, testExpected, "203.0.113.07", 1),
		"ipv6 expected":         strings.Replace(valid, testExpected, "2001:db8::1", 1),
		"zero length":           strings.Replace(valid, " "+strconv.Itoa(len(testCandidate))+"\n", " 0\n", 1),
		"leading zero length":   strings.Replace(valid, " "+strconv.Itoa(len(testCandidate))+"\n", " 0"+strconv.Itoa(len(testCandidate))+"\n", 1),
		"declared too short":    strings.Replace(valid, " "+strconv.Itoa(len(testCandidate))+"\n", " 5\n", 1),
		"declared too long":     strings.Replace(valid, " "+strconv.Itoa(len(testCandidate))+"\n", " 9000\n", 1),
		"over the cap":          strings.Replace(valid, " "+strconv.Itoa(len(testCandidate))+"\n", " 65537\n", 1),
		"digest mismatch":       strings.Replace(header, digest([]byte(testCandidate)), digest([]byte(candidate2())), 1) + "\n" + body,
		"truncated body":        valid[:len(valid)-5],
		"trailing body":         valid + "x",
		"receipt with body":     receipt + "\n" + body,
		"header without lf":     header,
		"header over 256 bytes": strings.Replace(header, testRequest, strings.Repeat("0", 300), 1) + "\n" + body,
		"nul in candidate":      submitFrame(testRequest, testOperation, testToken, "a\x00b"),
		"replacement char":      submitFrame(testRequest, testOperation, testToken, "a\ufffdb"),
		"invalid utf8":          "NEXUS-DNS/1 submit " + testRequest + " " + testIncarnation + " " + testOperation + " " + testToken + " " + digest([]byte{0xff}) + " " + testExpected + " 1\n\xff",
		"empty candidate":       submitFrame(testRequest, testOperation, testToken, ""),
	}
	for name, frame := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadFrame(strings.NewReader(frame)); err == nil {
				t.Fatalf("frame accepted: %q", frame)
			}
		})
	}
}

func candidate2() string { return testCandidate + "# second\n" }

func TestSubmitAdmitsExactlyOnce(t *testing.T) {
	h, launch, results := newHost(t)
	got := serve(t, h, submitFrame(testRequest, testOperation, testToken, testCandidate))
	wantResult(t, got, "result", "accepted")
	wantResult(t, got, "admission", "new")
	if len(launch.calls) != 1 || launch.calls[0].op != testOperation || launch.calls[0].ip != testExpected ||
		string(launch.calls[0].candidateBody) != testCandidate || launch.calls[0].env == "" {
		t.Fatalf("launcher calls = %+v", launch.calls)
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StateDir, "ops", testOperation, "intent")); err != nil {
		t.Fatalf("admission is not durable: %v", err)
	}

	replay := serve(t, h, submitFrame(testRequest, testOperation, testToken, testCandidate))
	wantResult(t, replay, "result", "accepted")
	wantResult(t, replay, "admission", "replay")
	if len(launch.calls) != 1 {
		t.Fatalf("replay started a second apply: %+v", launch.calls)
	}

	conflict := serve(t, h, submitFrame(testRequest, testOperation, testToken, candidate2()))
	wantResult(t, conflict, "result", "refused")
	wantResult(t, conflict, "reason", "id_conflict")

	pending := serve(t, h, receiptFrame(testRequest, testOperation, testToken, testCandidate))
	wantResult(t, pending, "result", "operation")
	wantResult(t, pending, "state", "pending")
	if _, err := os.Stat(filepath.Join(h.cfg.StateDir, "ops", testOperation, "candidate")); err != nil {
		t.Fatalf("pending receipt pruned the staged candidate: %v", err)
	}

	writeResult(t, results, testOperation, "verified", nil)
	terminal := serve(t, h, receiptFrame(testRequest, testOperation, testToken, testCandidate))
	wantResult(t, terminal, "state", "verified")
	if terminal.reply["candidate_revision"] != testOperation || terminal.reply["verified_revision"] != testOperation ||
		terminal.reply["reason"] != nil || terminal.reply["observed_at"] != testFinish {
		t.Fatalf("verified receipt = %v", terminal.reply)
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StateDir, "ops", testOperation, "candidate")); !os.IsNotExist(err) {
		t.Fatalf("terminal candidate was not pruned: %v", err)
	}
}

func TestSubmitRefusals(t *testing.T) {
	t.Run("retired", func(t *testing.T) {
		h, launch, _ := newHost(t)
		got := serve(t, h, submitFrameFor("99999999999999999999999999999999", testRequest, testOperation, testToken, testExpected, testCandidate))
		wantResult(t, got, "reason", "retired")
		if len(launch.calls) != 0 {
			t.Fatalf("retired incarnation started work")
		}
	})
	t.Run("stale", func(t *testing.T) {
		h, launch, _ := newHost(t)
		got := serve(t, h, submitFrame(testRequest, testOperation, testOtherOp, testCandidate))
		wantResult(t, got, "reason", "stale")
		if len(launch.calls) != 0 {
			t.Fatalf("stale token started work")
		}
	})
	t.Run("busy", func(t *testing.T) {
		h, _, _ := newHost(t)
		wantResult(t, serve(t, h, submitFrame(testRequest, testOperation, testToken, testCandidate)), "result", "accepted")
		got := serve(t, h, submitFrame(testRequest, testOtherOp, testToken, candidate2()))
		wantResult(t, got, "reason", "busy")
	})
	t.Run("repair required", func(t *testing.T) {
		h, _, results := newHost(t)
		wantResult(t, serve(t, h, submitFrame(testRequest, testOperation, testToken, testCandidate)), "result", "accepted")
		writeResult(t, results, testOperation, "unresolved", nil)
		got := serve(t, h, submitFrame(testRequest, testOtherOp, testToken, candidate2()))
		wantResult(t, got, "reason", "repair_required")
	})
	t.Run("capacity", func(t *testing.T) {
		h, _, results := newHost(t)
		for i := 0; i < MaxIntents; i++ {
			op := fmt.Sprintf("%032x", i)
			if got := serve(t, h, submitFrame(testRequest, op, testToken, testCandidate)); got.code != 0 {
				t.Fatalf("admission %d failed: %v", i, got.err)
			}
			writeResult(t, results, op, "verified", nil)
		}
		got := serve(t, h, submitFrame(testRequest, testOtherOp, testToken, testCandidate))
		wantResult(t, got, "reason", "capacity")
	})
}

func TestReplacementEnrollmentStartsAFreshStore(t *testing.T) {
	root := t.TempDir()
	state, results := filepath.Join(root, "state"), filepath.Join(root, "results")
	for _, dir := range []string{state, results} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	oldIncarnation := "99999999999999999999999999999999"
	old, err := NewHost(Config{
		Incarnation: oldIncarnation, BaseToken: testToken, GrantUser: "pilot", GrantUID: 1000,
		StateDir: state, ResultsDir: results,
	}, &fakeLauncher{})
	if err != nil {
		t.Fatal(err)
	}
	// An old-enrollment admission left without a driver result and a full old
	// record set must not fence or fill the replacement store.
	if err := old.store.admit(Intent{
		OperationID: testOtherOp, Incarnation: oldIncarnation, BaseToken: testToken,
		CandidateSHA256: digest([]byte(testCandidate)), ExpectedIPv4: testExpected,
		Length: len(testCandidate), AdmittedAt: "2026-12-12T18:00:00Z",
	}, []byte(testCandidate)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxIntents; i++ {
		op := fmt.Sprintf("%032x", i)
		intent := Intent{
			OperationID: op, Incarnation: oldIncarnation, BaseToken: "0123456789abcdef0123456789abcdef",
			CandidateSHA256: digest([]byte(testCandidate)), ExpectedIPv4: testExpected,
			Length: len(testCandidate), AdmittedAt: "2026-12-12T18:00:00Z",
		}
		if err := old.store.admit(intent, []byte(testCandidate)); err != nil {
			t.Fatal(err)
		}
	}
	replacement, err := NewHost(Config{
		Incarnation: testIncarnation, BaseToken: testToken, GrantUser: "pilot", GrantUID: 1000,
		StateDir: state, ResultsDir: results,
	}, &fakeLauncher{})
	if err != nil {
		t.Fatal(err)
	}
	got := serve(t, replacement, submitFrame(testRequest, testOperation, testToken, testCandidate))
	wantResult(t, got, "result", "accepted")
	wantResult(t, got, "admission", "new")

	// The old operation stays host-operator material: unreadable over the seam.
	foreign := serve(t, replacement, receiptFrameFor(oldIncarnation, testRequest, testOtherOp, testToken, testExpected, testCandidate))
	if foreign.code == 0 || foreign.reply != nil {
		t.Fatalf("replacement store answered for the previous incarnation: %+v", foreign)
	}
}

func TestReceiptStatesFollowTheDriver(t *testing.T) {
	cases := []struct {
		name       string
		driver     string
		extra      map[string]string
		state      string
		reason     any
		verified   any
		observedAt string
	}{
		{"verified", "verified", nil, "verified", nil, testOperation, testFinish},
		{"refused", "refused_validation", map[string]string{"reason": "unknown keyword"}, "refused_validation", "validation", nil, testFinish},
		{"restored", "restored", map[string]string{"predecessor": "op:" + testOtherOp}, "restored", "verification_failed", testOtherOp, testFinish},
		{"restored from foreign baseline", "restored", map[string]string{"predecessor": "sha256:abc"}, "restored", "verification_failed", nil, testFinish},
		{"unresolved", "unresolved", nil, "unresolved", "recovery_unproven", nil, testFinish},
		{"internal", "internal", nil, "unresolved", "recovery_unproven", nil, testFinish},
		{"pending record", "pending", nil, "pending", nil, nil, testFinish},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, results := newHost(t)
			wantResult(t, serve(t, h, submitFrame(testRequest, testOperation, testToken, testCandidate)), "result", "accepted")
			writeResult(t, results, testOperation, tc.driver, tc.extra)
			got := serve(t, h, receiptFrame(testRequest, testOperation, testToken, testCandidate))
			wantResult(t, got, "result", "operation")
			wantResult(t, got, "state", tc.state)
			if got.reply["reason"] != tc.reason || got.reply["verified_revision"] != tc.verified ||
				got.reply["observed_at"] != tc.observedAt {
				t.Fatalf("receipt = %v", got.reply)
			}
			if tc.driver == "pending" && got.reply["candidate_revision"] != testOperation {
				t.Fatalf("pending receipt did not name the candidate: %v", got.reply)
			}
		})
	}
}

func TestReceiptReadRefusals(t *testing.T) {
	h, _, results := newHost(t)
	wantResult(t, serve(t, h, submitFrame(testRequest, testOperation, testToken, testCandidate)), "result", "accepted")
	writeResult(t, results, testOperation, "verified", nil)

	notObserved := serve(t, h, receiptFrame(testRequest, testOtherOp, testToken, testCandidate))
	wantResult(t, notObserved, "result", "receipt_not_observed")

	mismatch := serve(t, h, receiptFrame(testRequest, testOperation, testOtherOp, testCandidate))
	if mismatch.code == 0 || mismatch.reply != nil {
		t.Fatalf("identity mismatch answered: %+v", mismatch)
	}

	foreign := serve(t, h, receiptFrameFor("99999999999999999999999999999999", testRequest, testOperation, testToken, testExpected, testCandidate))
	if foreign.code == 0 || foreign.reply != nil {
		t.Fatalf("foreign incarnation answered: %+v", foreign)
	}

	writeResult(t, results, testOperation, "weird", nil)
	unknown := serve(t, h, receiptFrame(testRequest, testOperation, testToken, testCandidate))
	if unknown.code == 0 || unknown.reply != nil {
		t.Fatalf("unknown driver state answered: %+v", unknown)
	}
}

func TestBadFrameHasNoEffect(t *testing.T) {
	h, launch, _ := newHost(t)
	for _, frame := range []string{"", "garbage\n", strings.Replace(submitFrame(testRequest, testOperation, testToken, testCandidate), "submit", "submitx", 1)} {
		got := serve(t, h, frame)
		if got.code != 2 || got.reply != nil || got.err == "" {
			t.Fatalf("frame %q = %+v", frame, got)
		}
	}
	if len(launch.calls) != 0 {
		t.Fatalf("a refused frame started work")
	}
	if entries, _ := os.ReadDir(filepath.Join(h.cfg.StateDir, "ops")); len(entries) != 0 {
		t.Fatalf("a refused frame left state: %v", entries)
	}
}

func TestLaunchFailureIsAnUnresolvedDisposition(t *testing.T) {
	h, launch, _ := newHost(t)
	launch.err = fmt.Errorf("unit did not start")
	wantResult(t, serve(t, h, submitFrame(testRequest, testOperation, testToken, testCandidate)), "result", "accepted")
	got := serve(t, h, receiptFrame(testRequest, testOperation, testToken, testCandidate))
	wantResult(t, got, "state", "unresolved")
	wantResult(t, got, "reason", "recovery_unproven")
}
