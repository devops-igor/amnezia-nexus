package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const capabilityTestResolveReply = `{"status":"ok","answers":[{"address":"11.0.0.3","family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"no_data"}}`

const capabilityTestMeasureReply = `{"family":"ipv4","measured_at":"2026-01-02T03:04:05.000Z","status":"ok","attempts":1,"connect_ms":2,"tls_ms":3,"negotiation_measured":true,"tls13":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true,"cert_valid":true,"cert_chain_bytes":1200}`

func capabilityReplyText(mutate func(map[string]any)) string {
	reply := validCapabilityReply()
	if mutate != nil {
		mutate(reply)
	}
	encoded, _ := json.Marshal(reply)
	return string(encoded)
}

func capabilityMissingPythonReply() string {
	return `{"status":"observed","python_probe":"missing","python3_version":"","python_openssl_version":"","native_chain_api":false,"native_tls13_x25519":"unknown","offers_hybrid_group":"unknown","openssl_cli_available":true,"openssl_cli_version":"3.0.13","openssl_cli_flags":"supported","openssl_cli_legacy_group":"unknown","openssl_cli_modern_pq_group":"unknown","host_available":true,"dig_available":false}`
}

func capabilityArgument(command string, index int) string {
	fields := strings.Fields(command)
	if index >= len(fields) {
		return ""
	}
	return strings.Trim(fields[index], "'")
}

// capabilityScanPipe runs the capability command, resolve and measure helpers
// in-process for a controlled ScanSNI fixture. It records every command so a
// test can prove ordering, one observation per scan and profile preservation.
type capabilityScanPipe struct {
	mu              sync.Mutex
	commands        []string
	scripts         map[string]string
	capabilityCalls int
	measureProfiles []string
	measureCount    int
	capability      func(ctx context.Context, call int) (string, string, int, error)
	resolveReply    string
	measureReply    string
}

func newCapabilityScanPipe() *capabilityScanPipe {
	return &capabilityScanPipe{
		scripts:      map[string]string{},
		resolveReply: capabilityTestResolveReply,
		measureReply: capabilityTestMeasureReply,
	}
}

func (p *capabilityScanPipe) exec(ctx context.Context, command, script string) (string, string, int, error) {
	p.mu.Lock()
	p.commands = append(p.commands, command)
	p.scripts[command] = script
	switch {
	case command == HostCapabilityCommand:
		p.capabilityCalls++
		call := p.capabilityCalls
		capability := p.capability
		p.mu.Unlock()
		if capability != nil {
			return capability(ctx, call)
		}
		return capabilityReplyText(nil), "", 0, nil
	case strings.HasPrefix(command, "python3 - resolve "):
		reply := p.resolveReply
		p.mu.Unlock()
		return reply, "", 0, nil
	case strings.HasPrefix(command, "python3 - measure "):
		p.measureCount++
		p.measureProfiles = append(p.measureProfiles, capabilityArgument(command, 6))
		reply := p.measureReply
		p.mu.Unlock()
		return reply, "", 0, nil
	default:
		p.mu.Unlock()
		return "", "unexpected fixture command", 2, nil
	}
}

func (p *capabilityScanPipe) snapshot() (commands []string, capabilityCalls, measureCount int, profiles []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.commands...), p.capabilityCalls, p.measureCount, append([]string(nil), p.measureProfiles...)
}

func TestScanCapabilityPreflightRunsOnceBeforeCandidatesOnSamePath(t *testing.T) {
	pipe := newCapabilityScanPipe()
	options := stubScanOptions(t, NewSSHDeploymentProbe(pipe.exec), "a.example.test", "b.example.test")
	options.Concurrency = 1
	options.EngineProfile = EngineProfileModernPQ
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 2 {
		t.Fatalf("report=%+v err=%v, want two measured rows", report, err)
	}
	commands, capabilityCalls, measureCount, profiles := pipe.snapshot()
	if len(commands) == 0 || commands[0] != HostCapabilityCommand {
		t.Fatalf("first command = %v, want the single capability observation at scan start", commands)
	}
	if capabilityCalls != 1 {
		t.Fatalf("capability observations = %d, want exactly one per scan", capabilityCalls)
	}
	if measureCount != 2 || len(profiles) != 2 || profiles[0] != EngineProfileModernPQ || profiles[1] != EngineProfileModernPQ {
		t.Fatalf("measure requests = %d profiles=%v, want two modern_pq measurements", measureCount, profiles)
	}
	capabilityScript := pipe.scripts[HostCapabilityCommand]
	if capabilityScript != deploymentCapabilityScript {
		t.Fatal("capability command did not receive the shipped capability script unchanged")
	}
	for _, forbidden := range []string{"def resolve(", "def measure(", "socket.", "wrap_socket("} {
		if strings.Contains(capabilityScript, forbidden) {
			t.Fatalf("capability script must stay a local read-only observation without candidate dials, found %q", forbidden)
		}
	}
	if report.EngineProfile != EngineProfileModernPQ {
		t.Fatalf("report engine profile = %q, want the configured modern_pq unchanged", report.EngineProfile)
	}
	for _, row := range report.Results {
		if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || row.EngineProfile != EngineProfileModernPQ {
			t.Fatalf("row = %+v, want the configured modern_pq measurement unchanged", row)
		}
	}
	capability := report.HostCapability
	if capability == nil || capability.Status != HostCapabilityStatusObserved {
		t.Fatalf("host capability = %+v, want an observed report", capability)
	}
	if capability.ConfiguredProfile != EngineProfileModernPQ ||
		capability.ConfiguredState != ProfileAvailabilityUnavailable ||
		capability.Availability[EngineProfileModernPQ].Reason != CapabilityReasonHybridOfferMissing {
		t.Fatalf("host capability configured/readiness = %+v, want modern_pq unavailable without legacy substitution", capability)
	}
	if capability.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
		t.Fatalf("legacy availability = %+v, want measurable beside the modern_pq gap", capability.Availability[EngineProfileLegacy])
	}
}

func TestScanCapabilityUnknownObservationLeavesRowsUnchanged(t *testing.T) {
	observedPipe := newCapabilityScanPipe()
	observedPipe.capability = func(context.Context, int) (string, string, int, error) {
		return capabilityReplyText(nil), "", 0, nil
	}
	unknownPipe := newCapabilityScanPipe()
	unknownPipe.capability = func(context.Context, int) (string, string, int, error) {
		return `{"status":"observed"`, "", 2, nil
	}
	transportPipe := newCapabilityScanPipe()
	transportPipe.capability = func(context.Context, int) (string, string, int, error) {
		return "", "", -1, errors.New("capability exec transport lost")
	}
	run := func(pipe *capabilityScanPipe) *ScanReport {
		t.Helper()
		options := stubScanOptions(t, NewSSHDeploymentProbe(pipe.exec), "a.example.test")
		options.EngineProfile = EngineProfileLegacy
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil {
			t.Fatalf("report=%+v err=%v", report, err)
		}
		return report
	}
	observed := run(observedPipe)
	unknown := run(unknownPipe)
	if observed.HostCapability == nil || observed.HostCapability.Status != HostCapabilityStatusObserved {
		t.Fatalf("observed capability = %+v", observed.HostCapability)
	}
	if unknown.HostCapability == nil || unknown.HostCapability.Status != HostCapabilityStatusUnknown ||
		unknown.HostCapability.Reason != CapabilityReasonInvalidReply {
		t.Fatalf("unknown capability = %+v, want unknown invalid_reply", unknown.HostCapability)
	}
	if !reflect.DeepEqual(observed.Results, unknown.Results) {
		t.Fatalf("results changed with the capability observation:\nobserved: %+v\nunknown:  %+v", observed.Results, unknown.Results)
	}
	if observed.Outcome != unknown.Outcome {
		t.Fatalf("outcome changed with capability observation: %q vs %q", observed.Outcome, unknown.Outcome)
	}
	lost := run(transportPipe)
	if lost.HostCapability == nil || lost.HostCapability.Status != HostCapabilityStatusUnknown ||
		lost.HostCapability.Reason != CapabilityReasonTransportLost {
		t.Fatalf("transport-loss capability = %+v, want unknown transport_lost", lost.HostCapability)
	}
	if !reflect.DeepEqual(observed.Results, lost.Results) || observed.Outcome != lost.Outcome {
		t.Fatalf("results changed with a capability transport loss:\nobserved: %+v\nlost:     %+v", observed.Results, lost.Results)
	}
}

func TestScanCapabilityPreflightBoundedTimeoutKeepsRows(t *testing.T) {
	pipe := newCapabilityScanPipe()
	pipe.capability = func(ctx context.Context, _ int) (string, string, int, error) {
		<-ctx.Done()
		return "", "", -1, ctx.Err()
	}
	options := stubScanOptions(t, NewSSHDeploymentProbe(pipe.exec), "a.example.test")
	options.Timeout = 40 * time.Millisecond
	options.EngineProfile = EngineProfileLegacy
	started := time.Now()
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	elapsed := time.Since(started)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("scan with stalled capability command took %s, want cancellation at the bounded observation timeout", elapsed)
	}
	commands, capabilityCalls, _, _ := pipe.snapshot()
	if capabilityCalls != 1 || len(commands) != 3 || commands[0] != HostCapabilityCommand {
		t.Fatalf("commands=%v observations=%d, want one bounded observation before resolve/measure", commands, capabilityCalls)
	}
	if report.HostCapability == nil || report.HostCapability.Status != HostCapabilityStatusUnknown ||
		report.HostCapability.Reason != CapabilityReasonObservationTimeout {
		t.Fatalf("host capability = %+v, want unknown observation_timeout", report.HostCapability)
	}
	if report.HostCapability.ConfiguredState != ProfileAvailabilityUnknown ||
		report.HostCapability.Availability[EngineProfileLegacy].State != ProfileAvailabilityUnknown {
		t.Fatalf("host capability availability = %+v, want unknown on observation failure", report.HostCapability)
	}
	row := report.Results[0]
	if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
		t.Fatalf("row=%+v outcome=%s, want the settled positive result preserved", row, report.Outcome)
	}
}

func TestScanCapabilityFreshObservationAfterCancellation(t *testing.T) {
	started := make(chan struct{}, 1)
	pipe := newCapabilityScanPipe()
	pipe.capability = func(ctx context.Context, call int) (string, string, int, error) {
		switch call {
		case 1:
			started <- struct{}{}
			<-ctx.Done()
			return "", "", -1, ctx.Err()
		case 2:
			return capabilityReplyText(nil), "", 0, nil
		default:
			return capabilityMissingPythonReply(), "", 0, nil
		}
	}
	probe := NewSSHDeploymentProbe(pipe.exec)
	options := stubScanOptions(t, probe, "a.example.test")
	options.EngineProfile = EngineProfileLegacy

	parent, cancel := context.WithCancel(t.Context())
	type outcome struct {
		report *ScanReport
		err    error
	}
	firstDone := make(chan outcome, 1)
	go func() {
		report, err := ScanSNI(parent, netip.MustParseAddr("127.0.0.1"), options)
		firstDone <- outcome{report: report, err: err}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("capability observation did not start")
	}
	cancel()
	var first outcome
	select {
	case first = <-firstDone:
	case <-time.After(3 * time.Second):
		t.Fatal("canceled scan did not return promptly")
	}
	if first.err != nil || first.report == nil {
		t.Fatalf("canceled scan report=%+v err=%v", first.report, first.err)
	}
	if first.report.HostCapability == nil || first.report.HostCapability.Status != HostCapabilityStatusUnknown ||
		first.report.HostCapability.Reason != CapabilityReasonObservationCanceled {
		t.Fatalf("canceled host capability = %+v, want unknown observation_canceled", first.report.HostCapability)
	}

	freshReport, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || freshReport == nil || len(freshReport.Results) != 1 {
		t.Fatalf("fresh scan report=%+v err=%v", freshReport, err)
	}
	if freshReport.HostCapability == nil || freshReport.HostCapability.Status != HostCapabilityStatusObserved ||
		freshReport.HostCapability.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
		t.Fatalf("fresh scan capability = %+v, want a newly observed measurable legacy profile", freshReport.HostCapability)
	}
	if freshReport.HostCapability.Reason == CapabilityReasonObservationCanceled {
		t.Fatalf("fresh scan reused the canceled observation: %+v", freshReport.HostCapability)
	}
	if row := freshReport.Results[0]; row.Status != "ok" || row.Compatibility != CompatibilityCompatible {
		t.Fatalf("fresh scan row = %+v, want compatible", row)
	}

	thirdReport, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || thirdReport == nil {
		t.Fatalf("third scan report=%+v err=%v", thirdReport, err)
	}
	third := thirdReport.HostCapability
	if third == nil || third.Status != HostCapabilityStatusObserved ||
		third.Availability[EngineProfileLegacy].State != ProfileAvailabilityUnavailable ||
		third.Availability[EngineProfileLegacy].Reason != CapabilityReasonPythonMissing {
		t.Fatalf("third scan capability = %+v, want a fresh python3_missing observation rather than the earlier positive", third)
	}
	_, capabilityCalls, _, _ := pipe.snapshot()
	if capabilityCalls != 3 {
		t.Fatalf("capability observations = %d, want one per scan (the canceled scan never cached a positive)", capabilityCalls)
	}
}

func TestScanCapabilityNoReuseAcrossProbes(t *testing.T) {
	positive := newCapabilityScanPipe()
	missing := newCapabilityScanPipe()
	missing.capability = func(context.Context, int) (string, string, int, error) {
		return capabilityMissingPythonReply(), "", 0, nil
	}
	run := func(pipe *capabilityScanPipe) *ScanReport {
		t.Helper()
		options := stubScanOptions(t, NewSSHDeploymentProbe(pipe.exec), "a.example.test")
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil {
			t.Fatalf("report=%+v err=%v", report, err)
		}
		return report
	}
	first := run(positive)
	second := run(missing)
	if first.HostCapability == nil || first.HostCapability.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
		t.Fatalf("first probe capability = %+v, want measurable", first.HostCapability)
	}
	if second.HostCapability == nil ||
		second.HostCapability.Availability[EngineProfileLegacy].Reason != CapabilityReasonPythonMissing {
		t.Fatalf("second probe capability = %+v, want its own python3_missing observation", second.HostCapability)
	}
	_, firstCalls, _, _ := positive.snapshot()
	_, secondCalls, _, _ := missing.snapshot()
	if firstCalls != 1 || secondCalls != 1 {
		t.Fatalf("observations positive=%d missing=%d, want one each with no cross-probe reuse", firstCalls, secondCalls)
	}
}

type capabilityGenerationProbe struct {
	mu              sync.Mutex
	observation     HostCapabilityObservation
	observationErr  error
	observed        int
	admitted        int
	generations     []string
	addresses       []netip.Addr
	admissionsTaken int
}

func (p *capabilityGenerationProbe) Resolve(context.Context, string) (ResolveObservation, error) {
	return answerObservation(p.addresses), nil
}

func (p *capabilityGenerationProbe) Measure(_ context.Context, _ string, address netip.Addr, _ time.Duration, _ string) (AddressMeasurement, error) {
	return deploymentOK(address, 2, 3), nil
}

func (p *capabilityGenerationProbe) ObserveCapabilities(context.Context) (HostCapabilityObservation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observed++
	return p.observation, p.observationErr
}

func (p *capabilityGenerationProbe) admit(context.Context) (CandidateAdmission, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	index := p.admitted
	if index >= len(p.generations) {
		index = len(p.generations) - 1
	}
	generation := ""
	if len(p.generations) > 0 {
		generation = p.generations[index]
	}
	p.admitted++
	p.admissionsTaken++
	return CandidateAdmission{TransportGeneration: generation}, nil
}

func TestScanCapabilityPositiveFencedToTransportGeneration(t *testing.T) {
	observation := HostCapabilityObservation{
		TransportGeneration:  "gen-1",
		PythonProbe:          capabilityPythonProbeOK,
		Python3Version:       "3.13.1",
		PythonOpenSSLVersion: "3.5.0",
		NativeChainAPI:       true,
		NativeTLS13X25519:    capabilityCLIGroupOffered,
		OffersHybridGroup:    capabilityCLIGroupOffered,
		HostAvailable:        true,
	}
	run := func(generations []string, obs HostCapabilityObservation, obsErr error) *ScanReport {
		t.Helper()
		probe := &capabilityGenerationProbe{
			observation:    obs,
			observationErr: obsErr,
			generations:    generations,
			addresses:      []netip.Addr{scanFixtureAddress},
		}
		options := stubScanOptions(t, probe, "a.example.test", "b.example.test")
		options.Concurrency = 1
		options.EngineProfile = EngineProfileModernPQ
		options.AdmitCandidate = probe.admit
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 2 {
			t.Fatalf("report=%+v err=%v, want two measured rows", report, err)
		}
		probe.mu.Lock()
		observed, admitted := probe.observed, probe.admissionsTaken
		probe.mu.Unlock()
		if observed != 1 || admitted != 2 {
			t.Fatalf("observed=%d admitted=%d, want one observation and two admissions", observed, admitted)
		}
		for _, row := range report.Results {
			if row.Status != "ok" || row.Compatibility != CompatibilityCompatible {
				t.Fatalf("row = %+v, want rows unaffected by capability freshness", row)
			}
		}
		return report
	}

	same := run([]string{"gen-1", "gen-1"}, observation, nil)
	if same.HostCapability == nil || same.HostCapability.Status != HostCapabilityStatusObserved ||
		same.HostCapability.Availability[EngineProfileModernPQ].State != ProfileAvailabilityMeasurable {
		t.Fatalf("same-generation capability = %+v, want observed measurable", same.HostCapability)
	}
	changed := run([]string{"gen-1", "gen-2"}, observation, nil)
	if changed.HostCapability == nil || changed.HostCapability.Status != HostCapabilityStatusUnknown ||
		changed.HostCapability.Reason != CapabilityReasonTransportGenerationChanged {
		t.Fatalf("changed-generation capability = %+v, want unknown %s", changed.HostCapability, CapabilityReasonTransportGenerationChanged)
	}
	if changed.HostCapability.ConfiguredState != ProfileAvailabilityUnknown ||
		changed.HostCapability.Python3 != nil || changed.HostCapability.CLIOpenSSL != nil {
		t.Fatalf("changed-generation capability = %+v, want stale observed facts withheld", changed.HostCapability)
	}
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		if got := changed.HostCapability.Availability[profile]; got.State != ProfileAvailabilityUnknown ||
			got.Reason != CapabilityReasonTransportGenerationChanged {
			t.Fatalf("%s availability = %+v, want unknown %s", profile, got, CapabilityReasonTransportGenerationChanged)
		}
	}
	unknown := run([]string{"gen-1", "gen-2"}, HostCapabilityObservation{}, errors.New("transport lost"))
	if unknown.HostCapability == nil || unknown.HostCapability.Status != HostCapabilityStatusUnknown ||
		unknown.HostCapability.Reason != CapabilityReasonObservationFailed {
		t.Fatalf("failed-observation capability = %+v, want its own unknown reason preserved", unknown.HostCapability)
	}
}

func capabilityMeasurementPathEnv(dir string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "PATH=") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func capabilityScriptExecutor(t *testing.T, toolDir, prefix, capabilityRaw, caFile, host, port string, commands *[]string) DeploymentExecFunc {
	t.Helper()
	return func(ctx context.Context, command, script string) (string, string, int, error) {
		if commands != nil {
			*commands = append(*commands, command)
		}
		switch {
		case command == HostCapabilityCommand:
			return capabilityRaw, "", 0, nil
		case strings.HasPrefix(command, "python3 - resolve "):
			return fmt.Sprintf(`{"status":"ok","answers":[{"address":%q,"family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"no_data"}}`, scanFixtureAddress.String()), "", 0, nil
		case strings.HasPrefix(command, "python3 - measure "):
			fields := strings.Fields(command)
			args := []string{"-"}
			for _, field := range fields[2:] {
				args = append(args, strings.Trim(field, "'"))
			}
			if len(args) != 7 {
				return "", "unexpected measure command shape", 2, nil
			}
			args[3] = host
			args[4] = port
			cmd := exec.CommandContext(ctx, "python3", args...)
			cmd.Stdin = strings.NewReader(prefix + script)
			cmd.Env = append(capabilityMeasurementPathEnv(toolDir), "SSL_CERT_FILE="+caFile)
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			if err == nil {
				return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), 0, nil
			}
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), exitErr.ExitCode(), nil
			}
			return "", "", -1, err
		default:
			return "", "unexpected fixture command", 2, nil
		}
	}
}

func runCapabilityControlScan(t *testing.T, prefix, capabilityRaw string, exec DeploymentExecFunc, profile string, commands *[]string, override func(string) (string, int)) *ScanReport {
	t.Helper()
	*commands = nil
	var probe *SSHDeploymentProbe
	if override == nil {
		probe = NewSSHDeploymentProbe(exec)
	} else {
		probe = NewSSHDeploymentProbe(func(ctx context.Context, command, script string) (string, string, int, error) {
			if command == HostCapabilityCommand {
				*commands = append(*commands, command)
				raw, status := override(capabilityRaw)
				return raw, "", status, nil
			}
			return exec(ctx, command, script)
		})
	}
	options := stubScanOptions(t, probe, scanFixtureDomain)
	options.EngineProfile = profile
	options.Timeout = 3 * time.Second
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	return report
}

func TestScanCapabilityUbuntu2404ControlEndToEnd(t *testing.T) {
	realOpenssl := requireHostOpenssl(t)
	peer, caFile := startScriptPeer(t, scanFixtureDomain, nil)
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	// The stock 24.04 client accepts the classical group argument and rejects
	// the hybrid group name before connecting, exactly like OpenSSL 3.0.13.
	toolDir := capabilityStubEnv(t, capabilityToolEnv{
		python: true, cli: true, cliVersion: "3.0.13", cliFlags: true, host: true,
		cliDelegate: realOpenssl, cliRejectModernPQ: true,
	})
	capabilityRaw, code := runCapabilityScriptSource(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), toolDir)
	if code != 0 {
		t.Fatalf("capability producer exit=%d stdout=%q", code, capabilityRaw)
	}

	var commands []string
	exec := capabilityScriptExecutor(t, toolDir, ubuntu2404CapabilityPrefix, capabilityRaw, caFile, host, port, &commands)
	scan := func(profile string, capabilityOverride func(string) (string, int)) (*ScanReport, []string) {
		t.Helper()
		report := runCapabilityControlScan(t, ubuntu2404CapabilityPrefix, capabilityRaw, exec, profile, &commands, capabilityOverride)
		return report, append([]string(nil), commands...)
	}

	legacy, legacyCommands := scan(EngineProfileLegacy, nil)
	legacyRow := legacy.Results[0]
	if legacyRow.Status != "ok" || legacyRow.Compatibility != CompatibilityCompatible ||
		legacyRow.CertChainBytes == nil || *legacyRow.CertChainBytes <= 0 || legacyRow.EngineProfile != EngineProfileLegacy {
		t.Fatalf("legacy Ubuntu 24.04 row = %+v, want measurable compatible row with the deciding openssl-client exchange", legacyRow)
	}
	if legacy.Outcome != OutcomeMeasured {
		t.Fatalf("legacy outcome = %s, want measured", legacy.Outcome)
	}
	legacyCapability := legacy.HostCapability
	if legacyCapability == nil || legacyCapability.Status != HostCapabilityStatusObserved ||
		legacyCapability.ChainMechanism != ChainMechanismOpenSSLClient ||
		legacyCapability.CLIOpenSSL == nil ||
		legacyCapability.CLIOpenSSL.LegacyGroup != capabilityCLIGroupOffered ||
		legacyCapability.CLIOpenSSL.ModernPQGroup != capabilityCLIGroupNotOffered ||
		legacyCapability.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable ||
		legacyCapability.Availability[EngineProfileModernPQ].State != ProfileAvailabilityUnavailable ||
		legacyCapability.Availability[EngineProfileModernPQ].Reason != CapabilityReasonHybridOfferMissing {
		t.Fatalf("legacy capability = %+v, want legacy measurable and modern_pq unavailable on the 24.04 control", legacyCapability)
	}
	if legacyCapability.EvidenceLimits == nil ||
		legacyCapability.EvidenceLimits.ClientCertificateRequest != EvidenceLimitClientCertUnavailableBelow313 ||
		legacyCapability.EvidenceLimits.TruncatedCollectorOutput != EvidenceLimitTruncatedCollectorInconclusive ||
		legacyCapability.EvidenceLimits.RequiredChainSize != EvidenceLimitRequiredChainSizeMeasured ||
		legacyCapability.EvidenceLimits.ChainBudgetBytes[EngineProfileLegacy] != legacyMaxChainBytes ||
		legacyCapability.EvidenceLimits.ChainBudgetBytes[EngineProfileModernPQ] != modernPQMaxChainBytes {
		t.Fatalf("legacy capability evidence limits = %+v, want the accepted envelope limits and profile budgets",
			legacyCapability.EvidenceLimits)
	}
	if len(legacyCommands) < 2 || legacyCommands[0] != HostCapabilityCommand {
		t.Fatalf("legacy commands = %v, want the capability observation before the candidate work", legacyCommands)
	}
	if !strings.Contains(strings.Join(legacyCommands, "\n"), "'legacy'") {
		t.Fatalf("legacy commands = %v, want the configured legacy profile preserved", legacyCommands)
	}

	modern, modernCommands := scan(EngineProfileModernPQ, nil)
	modernRow := modern.Results[0]
	if modernRow.EngineProfile != EngineProfileModernPQ || modernRow.Status == "ok" ||
		modernRow.Compatibility != CompatibilityUnknownCapability || modernRow.Compatibility.Rejected() {
		t.Fatalf("modern_pq Ubuntu 24.04 row = %+v, want inconclusive and non-selectable without legacy substitution", modernRow)
	}
	modernCapability := modern.HostCapability
	if modernCapability == nil || modernCapability.ConfiguredProfile != EngineProfileModernPQ ||
		modernCapability.ConfiguredState != ProfileAvailabilityUnavailable ||
		modernCapability.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
		t.Fatalf("modern_pq capability = %+v, want configured modern_pq unavailable with legacy availability reported separately", modernCapability)
	}
	if !strings.Contains(strings.Join(modernCommands, "\n"), "'modern_pq'") {
		t.Fatalf("modern_pq commands = %v, want the configured modern_pq probe shape preserved", modernCommands)
	}
	if modern.Outcome == OutcomeMeasured || modern.Outcome == OutcomeNoCompatibleTarget {
		t.Fatalf("modern_pq outcome = %s, want no compatible/verdict claim", modern.Outcome)
	}

	legacyControl, _ := scan(EngineProfileLegacy, func(string) (string, int) { return "{", 0 })
	if !reflect.DeepEqual(capabilityResultSemantics(legacy.Results), capabilityResultSemantics(legacyControl.Results)) {
		t.Fatalf("legacy rows changed with the capability observation: %+v vs %+v", legacy.Results, legacyControl.Results)
	}
	if legacyControl.HostCapability == nil || legacyControl.HostCapability.Status != HostCapabilityStatusUnknown {
		t.Fatalf("legacy control capability = %+v, want unknown observation without row change", legacyControl.HostCapability)
	}
	modernControl, _ := scan(EngineProfileModernPQ, func(string) (string, int) { return "{", 0 })
	if !reflect.DeepEqual(capabilityResultSemantics(modern.Results), capabilityResultSemantics(modernControl.Results)) {
		t.Fatalf("modern_pq rows changed with the capability observation: %+v vs %+v", modern.Results, modernControl.Results)
	}
}

func TestScanCapabilityModernClientGroupEndToEnd(t *testing.T) {
	realOpenssl := requireHostHybridOpenssl(t)
	peer, caFile := startScriptPeer(t, scanFixtureDomain, nil)
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	toolDir := capabilityStubEnv(t, capabilityToolEnv{
		python: true, cli: true, cliVersion: "3.5.10", cliFlags: true, host: true,
		cliGroups: "x25519:X25519MLKEM768", cliDelegate: realOpenssl,
	})
	capabilityRaw, code := runCapabilityScriptSource(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), toolDir)
	if code != 0 {
		t.Fatalf("capability producer exit=%d stdout=%q", code, capabilityRaw)
	}

	var commands []string
	exec := capabilityScriptExecutor(t, toolDir, ubuntu2404CapabilityPrefix, capabilityRaw, caFile, host, port, &commands)
	report := runCapabilityControlScan(t, ubuntu2404CapabilityPrefix, capabilityRaw, exec, EngineProfileModernPQ, &commands, nil)
	row := report.Results[0]
	if row.EngineProfile != EngineProfileModernPQ || row.Status != "ok" || row.Compatibility != CompatibilityCompatible ||
		row.CertChainBytes == nil || *row.CertChainBytes <= 0 || report.Outcome != OutcomeMeasured {
		t.Fatalf("modern_pq client-accepted row = %+v outcome=%s, want a measured compatible modern_pq result", row, report.Outcome)
	}
	capability := report.HostCapability
	if capability == nil || capability.ChainMechanism != ChainMechanismOpenSSLClient ||
		capability.ConfiguredProfile != EngineProfileModernPQ ||
		capability.ConfiguredState != ProfileAvailabilityMeasurable ||
		capability.Availability[EngineProfileModernPQ].State != ProfileAvailabilityMeasurable ||
		capability.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
		t.Fatalf("capability = %+v, want both profiles measurable through the modern-capable deciding client", capability)
	}
	if !strings.Contains(strings.Join(commands, "\n"), "'modern_pq'") {
		t.Fatalf("commands = %v, want the configured modern_pq command shape preserved", commands)
	}
}

// capabilityResultSemantics projects away wall-clock observations so two
// scans of the same loopback peer can be compared for result semantics.
func capabilityResultSemantics(results []ScanResult) []map[string]any {
	out := make([]map[string]any, 0, len(results))
	for _, row := range results {
		addresses := make([]map[string]any, 0, len(row.Addresses))
		for _, address := range row.Addresses {
			addresses = append(addresses, map[string]any{
				"address": address.Address, "status": address.Status, "failure": address.Failure,
				"tls13": address.TLS13, "curve": address.Curve, "x25519": address.X25519,
				"alpn": address.ALPN, "alpn_h2": address.ALPNH2, "negotiation_measured": address.NegotiationMeasured,
				"cert_valid": address.CertValid, "cert_chain_bytes": address.CertChainBytes,
				"attempts": address.Attempts, "reason": address.Reason,
			})
		}
		out = append(out, map[string]any{
			"domain": row.Domain, "status": row.Status, "compatibility": row.Compatibility,
			"engine_profile": row.EngineProfile, "resolved_ips": row.ResolvedIPs,
			"tls13": row.TLS13, "curve": row.Curve, "x25519": row.X25519, "alpn": row.ALPN,
			"alpn_h2": row.ALPNH2, "negotiation_measured": row.NegotiationMeasured,
			"cert_chain_bytes": row.CertChainBytes, "sample_count": row.SampleCount,
			"proximity_score": row.ProximityScore, "addresses": addresses,
		})
	}
	return out
}

func TestScanCapabilityMissingDNSToolsKeepsFamilyEvidence(t *testing.T) {
	missingTools := capabilityReplyText(func(reply map[string]any) {
		reply["host_available"] = false
		reply["dig_available"] = false
	})
	runHostCalls := 0
	probe := func(resolveReply string) *SSHDeploymentProbe {
		runHostCalls = 0
		return NewSSHDeploymentProbe(func(_ context.Context, command, _ string) (string, string, int, error) {
			switch {
			case command == HostCapabilityCommand:
				return missingTools, "", 0, nil
			case strings.HasPrefix(command, "python3 - resolve "):
				return resolveReply, "", 0, nil
			case strings.HasPrefix(command, "python3 - measure "):
				return capabilityTestMeasureReply, "", 0, nil
			default:
				return "", "unexpected fixture command", 2, nil
			}
		}).WithHostCommandRunner(func(_ context.Context, command string) (string, string, int, error) {
			runHostCalls++
			return "none", "", 0, nil
		})
	}

	ambiguous := `{"status":"ok","answers":[{"address":"11.0.0.3","family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"unknown"}}`
	options := stubScanOptions(t, probe(ambiguous), "a.example.test")
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "dns_failed" || row.Compatibility != "" || row.Compatibility.Rejected() ||
		row.Compatibility == CompatibilityCompatible {
		t.Fatalf("ambiguous family row = %+v, want unresolved dns_failed without absent/compatible/rejection claims", row)
	}
	if runHostCalls == 0 {
		t.Fatal("ambiguous family was not confirmed against the deployment host's DNS tool path")
	}
	capability := report.HostCapability
	if capability == nil || capability.TerminalNegative == nil ||
		capability.TerminalNegative.State != TerminalNegativeUnavailable ||
		capability.TerminalNegative.Reason != CapabilityReasonDNSUtilityMissing {
		t.Fatalf("host capability = %+v, want unavailable terminal-negative confirmation", capability)
	}
	if capability.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
		t.Fatalf("legacy availability = %+v, want measurable despite missing DNS tools", capability.Availability[EngineProfileLegacy])
	}

	completeOptions := stubScanOptions(t, probe(capabilityTestResolveReply), "a.example.test")
	completeReport, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), completeOptions)
	if err != nil || completeReport == nil || len(completeReport.Results) != 1 {
		t.Fatalf("complete report=%+v err=%v", completeReport, err)
	}
	completeRow := completeReport.Results[0]
	if completeRow.Status != "ok" || completeRow.Compatibility != CompatibilityCompatible || completeReport.Outcome != OutcomeMeasured {
		t.Fatalf("complete family row = %+v outcome=%s, want already-complete evidence unchanged", completeRow, completeReport.Outcome)
	}
}

func TestScanCapabilityReportAbsentOnProbeWithoutObservation(t *testing.T) {
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{scanFixtureAddress}), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return deploymentOK(address, 2, 3), nil
		},
	}
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
	if err != nil || report == nil {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if report.HostCapability != nil {
		t.Fatalf("host capability = %+v, want absent for a probe without the capability observation", report.HostCapability)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if strings.Contains(string(encoded), "host_capability") {
		t.Fatalf("report without capability observation carried host_capability: %s", encoded)
	}
	if report.Results[0].Status != "ok" || report.Results[0].Compatibility != CompatibilityCompatible {
		t.Fatalf("row = %+v, want the existing tunneled/stub semantic unchanged", report.Results[0])
	}
}
