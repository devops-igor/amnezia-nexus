package handlers

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

const scanCapabilityMissingDNSToolsReply = `{"dig_available":false,"host_available":false,"native_chain_api":false,"native_tls13_x25519":"offered","offers_hybrid_group":"not_offered","openssl_cli_available":true,"openssl_cli_flags":"supported","openssl_cli_legacy_group":"offered","openssl_cli_modern_pq_group":"not_offered","openssl_cli_version":"3.0.13","python3_version":"3.12.3","python_openssl_version":"3.0.13","python_probe":"ok","status":"observed"}`

func capabilityReplyForHandler(t *testing.T, scanReport *scanner.ScanReport) *scanner.HostCapabilityReport {
	t.Helper()
	if scanReport == nil || scanReport.HostCapability == nil {
		t.Fatalf("scan report missing host_capability: %+v", scanReport)
	}
	return scanReport.HostCapability
}

func TestScanRealitySNICapabilityPreflightAtScanStart(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
		}
		t.Errorf("unexpected helper command %q", command)
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"a.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{
		ObservationSamples: 1, Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if scanErr != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v, want one measured row", report, scanErr)
	}
	row := scanResultForDomain(t, report, "a.example.test")
	if row.Status != "ok" || row.Compatibility != scanner.CompatibilityCompatible || report.Outcome != scanner.OutcomeMeasured {
		t.Fatalf("row=%+v outcome=%s, want the settled positive result unchanged", row, report.Outcome)
	}
	capability := capabilityReplyForHandler(t, report)
	if capability.Status != scanner.HostCapabilityStatusObserved ||
		capability.ConfiguredProfile != scanner.EngineProfileLegacy ||
		capability.ConfiguredState != scanner.ProfileAvailabilityMeasurable {
		t.Fatalf("capability = %+v, want observed with the configured legacy profile measurable", capability)
	}
	if capability.ChainMechanism != scanner.ChainMechanismOpenSSLClient ||
		capability.Python3 == nil || capability.Python3.Version != "3.12.3" ||
		capability.Python3.LinkedOpenSSLVersion != "3.0.13" ||
		capability.CLIOpenSSL == nil || !capability.CLIOpenSSL.Available || capability.CLIOpenSSL.Version != "3.0.13" {
		t.Fatalf("capability observations = %+v, want separate python/linked-openssl/CLI diagnostics", capability)
	}
	if got := capability.Availability[scanner.EngineProfileLegacy]; got.State != scanner.ProfileAvailabilityMeasurable {
		t.Fatalf("legacy availability = %+v, want measurable", got)
	}
	if got := capability.Availability[scanner.EngineProfileModernPQ]; got.State != scanner.ProfileAvailabilityUnavailable ||
		got.Reason != scanner.CapabilityReasonHybridOfferMissing {
		t.Fatalf("modern_pq availability = %+v, want unavailable with %s", got, scanner.CapabilityReasonHybridOfferMissing)
	}
	if capability.TerminalNegative == nil || capability.TerminalNegative.State != scanner.TerminalNegativeAvailable ||
		capability.TerminalNegative.Tool != "host" {
		t.Fatalf("terminal-negative capability = %+v, want available through host", capability.TerminalNegative)
	}

	capabilityCommands := fixture.capabilityCommands()
	if len(capabilityCommands) != 1 || capabilityCommands[0] != scanner.HostCapabilityCommand {
		t.Fatalf("capability commands = %v, want exactly one scan-start observation", capabilityCommands)
	}
	if len(fixture.capabilityCommandsForConnection(1)) != 1 || fixture.connectionCount() != 1 {
		t.Fatalf("capability commands by connection = %v connections=%d, want one observation on the scan connection",
			fixture.capabilityCommandsForConnection(1), fixture.connectionCount())
	}
	helperCommands := fixture.commandsSnapshot()
	if len(helperCommands) != 2 || scanExecMode(helperCommands[0]) != "resolve" || scanExecMode(helperCommands[1]) != "measure" {
		t.Fatalf("helper commands = %v, want the capability observation before resolve then measure", helperCommands)
	}
	if fixture.otherChannels.Load() != 0 {
		t.Fatalf("non-exec SSH channels = %d, want zero direct-tcpip/candidate dials", fixture.otherChannels.Load())
	}
	if fixture.sessionChannels.Load() != 3 {
		t.Fatalf("SSH session channels = %d, want capability observation plus resolve and measure", fixture.sessionChannels.Load())
	}
	capabilityScript := fixture.scriptFor(scanner.HostCapabilityCommand)
	for _, marker := range []string{"def capability_main(", "def host_offers_hybrid_group(", "OPENSSL_VERSION_INFO"} {
		if !strings.Contains(capabilityScript, marker) {
			t.Fatalf("capability script missing %q; the shipped capability source did not reach the host stdin", marker)
		}
	}
	for _, forbidden := range []string{"def resolve(", "def measure(", "a.example.test"} {
		if strings.Contains(capabilityScript, forbidden) {
			t.Fatalf("capability script must not carry candidate work or names, found %q", forbidden)
		}
	}

	wire, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	for _, fragment := range []string{
		`"host_capability":`, `"configured_profile":"legacy"`, `"configured_state":"measurable"`,
		`"openssl_cli":{"available":true,"version":"3.0.13","s_client_flags":"supported","legacy_group":"offered","modern_pq_group":"not_offered"}`, `"chain_mechanism":"openssl_client"`,
		`"terminal_negative_confirmation":`, `"availability":`, `"hybrid_group_not_offered"`,
		`"evidence_limits":{"client_certificate_request":"unavailable_below_python_313","truncated_collector_output":"inconclusive_below_python_313","required_chain_size":"measured","chain_budget_bytes":{"legacy":8192,"modern_pq":17408}}`,
	} {
		if !strings.Contains(string(wire), fragment) {
			t.Fatalf("wire report missing %s: %s", fragment, wire)
		}
	}
}

func TestScanRealitySNICapabilityKeepsConfiguredModernPQProfile(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
		case "measure":
			if scanExecArg(command, 6) != scanner.EngineProfileModernPQ {
				t.Errorf("measure profile = %q, want the configured modern_pq without legacy substitution", scanExecArg(command, 6))
			}
			fields := scanOKFields(2, 3, 1)
			delete(fields, "curve")
			delete(fields, "x25519")
			fields["group_unobserved"] = true
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), fields)}
		}
		t.Errorf("unexpected helper command %q", command)
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"a.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{
		Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second,
		EngineProfile: scanner.EngineProfileModernPQ, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if scanErr != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v, want one measured row", report, scanErr)
	}
	if report.EngineProfile != scanner.EngineProfileModernPQ {
		t.Fatalf("report profile = %q, want the configured modern_pq unchanged", report.EngineProfile)
	}
	row := scanResultForDomain(t, report, "a.example.test")
	if row.EngineProfile != scanner.EngineProfileModernPQ || row.Compatibility != scanner.CompatibilityCompatible ||
		row.Status != "ok" {
		t.Fatalf("row = %+v, want the configured modern_pq row unchanged by the capability readout", row)
	}
	capability := capabilityReplyForHandler(t, report)
	if capability.ConfiguredProfile != scanner.EngineProfileModernPQ ||
		capability.ConfiguredState != scanner.ProfileAvailabilityUnavailable ||
		capability.Availability[scanner.EngineProfileLegacy].State != scanner.ProfileAvailabilityMeasurable {
		t.Fatalf("capability = %+v, want configured modern_pq unavailable and legacy availability reported separately", capability)
	}
	if len(fixture.capabilityCommands()) != 1 {
		t.Fatalf("capability commands = %v, want one", fixture.capabilityCommands())
	}
}

func TestScanRealitySNICapabilityMissingDNSToolsKeepsRows(t *testing.T) {
	t.Run("ambiguous family stays unresolved", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: `{"status":"ok","answers":[{"address":"11.0.0.4","family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"unknown"}}`}
			case "measure":
				t.Errorf("ambiguous family must not be measured: %q", command)
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
			if strings.Contains(command, "command -v host") {
				return scanExecReply{stdout: "none\n"}
			}
			t.Errorf("unexpected command %q", command)
			return scanExecReply{stdout: "", exitCode: 2}
		})
		fixture.setCapabilityHandler(func(command, _ string) scanExecReply {
			if command != scanner.HostCapabilityCommand {
				t.Errorf("capability command = %q", command)
			}
			return scanExecReply{stdout: scanCapabilityMissingDNSToolsReply}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"a.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{
			Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		if scanErr != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("report=%+v err=%v, want one row", report, scanErr)
		}
		row := report.Results[0]
		if row.Status != "dns_failed" || row.Compatibility != "" || row.Compatibility.Rejected() ||
			row.Compatibility == scanner.CompatibilityCompatible {
			t.Fatalf("row = %+v, want ambiguous family kept unresolved and non-selectable", row)
		}
		capability := capabilityReplyForHandler(t, report)
		if capability.TerminalNegative == nil || capability.TerminalNegative.State != scanner.TerminalNegativeUnavailable ||
			capability.TerminalNegative.Reason != scanner.CapabilityReasonDNSUtilityMissing {
			t.Fatalf("terminal-negative = %+v, want unavailable dns_utility_missing", capability.TerminalNegative)
		}
		if capability.Availability[scanner.EngineProfileLegacy].State != scanner.ProfileAvailabilityMeasurable {
			t.Fatalf("legacy availability = %+v, want measurable despite missing DNS tools", capability.Availability[scanner.EngineProfileLegacy])
		}
	})
	t.Run("already complete family evidence stays compatible", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			t.Errorf("unexpected command %q", command)
			return scanExecReply{stdout: "", exitCode: 2}
		})
		fixture.setCapabilityHandler(func(string, string) scanExecReply {
			return scanExecReply{stdout: scanCapabilityMissingDNSToolsReply}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"a.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{
			Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		if scanErr != nil || report == nil || len(report.Results) != 1 || report.Outcome != scanner.OutcomeMeasured {
			t.Fatalf("report=%+v err=%v, want measured with complete family evidence", report, scanErr)
		}
		row := report.Results[0]
		if row.Status != "ok" || row.Compatibility != scanner.CompatibilityCompatible {
			t.Fatalf("row = %+v, want already-complete family evidence kept compatible", row)
		}
		capability := capabilityReplyForHandler(t, report)
		if capability.TerminalNegative == nil || capability.TerminalNegative.State != scanner.TerminalNegativeUnavailable {
			t.Fatalf("terminal-negative = %+v, want unavailable tool capability without global profile failure", capability.TerminalNegative)
		}
	})
}

func TestScanRealitySNICapabilityBoundedTimeoutKeepsRows(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t,
		func(command string) bool { return command == scanner.HostCapabilityCommand },
		func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			t.Errorf("unexpected command %q", command)
			return scanExecReply{stdout: "", exitCode: 2}
		})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"a.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{
		Inventory: inventory, Concurrency: 1, Timeout: 200 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	elapsed := time.Since(started)
	if scanErr != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v, want a bounded scan with its measured row", report, scanErr)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("stalled capability observation delayed the scan %s, want bounded by the shared request budget", elapsed)
	}
	if len(fixture.capabilityCommands()) != 1 {
		t.Fatalf("capability commands = %v, want the single bounded observation attempt", fixture.capabilityCommands())
	}
	row := report.Results[0]
	if row.Status != "ok" || row.Compatibility != scanner.CompatibilityCompatible || report.Outcome != scanner.OutcomeMeasured {
		t.Fatalf("row = %+v outcome=%s, want the settled row unchanged by the observation timeout", row, report.Outcome)
	}
	capability := capabilityReplyForHandler(t, report)
	if capability.Status != scanner.HostCapabilityStatusUnknown ||
		capability.Reason != scanner.CapabilityReasonObservationTimeout ||
		capability.ConfiguredState != scanner.ProfileAvailabilityUnknown {
		t.Fatalf("capability = %+v, want unknown observation_timeout", capability)
	}
	for _, profile := range []string{scanner.EngineProfileLegacy, scanner.EngineProfileModernPQ} {
		if got := capability.Availability[profile]; got.State != scanner.ProfileAvailabilityUnknown ||
			got.Reason != scanner.CapabilityReasonObservationTimeout {
			t.Fatalf("%s availability = %+v, want unknown observation_timeout", profile, got)
		}
	}
}

func TestScanRealitySNICapabilityPositiveInvalidatedOnGenerationReplacement(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			if scanExecArg(command, 3) == "a.example.test" {
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
			}
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
		}
		t.Errorf("unexpected command %q", command)
		return scanExecReply{stdout: "", exitCode: 2}
	})
	fixture.setSessionCap(1)
	// OPEN 1 is the capability observation, OPEN 2 A's resolve, OPEN 3 A's
	// measurement, whose unanswered reply forces a guarded generation
	// replacement before candidate B is admitted on generation 2.
	fixture.loseOpenReply(func(connID, open int) (time.Duration, bool) {
		return 900 * time.Millisecond, connID == 1 && open == 3
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"a.example.test", "b.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{
		Inventory: inventory, Concurrency: 1, Timeout: 550 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if scanErr != nil || report == nil || len(report.Results) != 2 || ctx.Err() != nil {
		t.Fatalf("report=%+v err=%v ctx=%v, want the timed-out A observation and healthy B on one replacement",
			report, scanErr, ctx.Err())
	}
	stalled := scanResultForDomain(t, report, "a.example.test")
	if stalled.Status != "measurement_unavailable" || stalled.SampleCount != 1 {
		t.Fatalf("stalled candidate = %+v, want the explicit timed-out observation with no replay", stalled)
	}
	healthy := scanResultForDomain(t, report, "b.example.test")
	if healthy.Status != "ok" || healthy.Compatibility != scanner.CompatibilityCompatible || healthy.RTTMS == nil || *healthy.RTTMS != 5 {
		t.Fatalf("replacement candidate = %+v, want a compatible measurement on the new generation", healthy)
	}
	if fixture.connectionCount() != 2 {
		t.Fatalf("connections = %d, want the initial generation and one guarded replacement", fixture.connectionCount())
	}
	if got := fixture.capabilityCommandsForConnection(1); len(got) != 1 {
		t.Fatalf("generation 1 capability commands = %v, want the one scan-start observation", got)
	}
	if got := fixture.capabilityCommandsForConnection(2); len(got) != 0 {
		t.Fatalf("generation 2 capability commands = %v, want no observation replayed on the replacement", got)
	}
	capability := capabilityReplyForHandler(t, report)
	if capability.Status != scanner.HostCapabilityStatusUnknown ||
		capability.Reason != scanner.CapabilityReasonTransportGenerationChanged ||
		capability.ConfiguredState != scanner.ProfileAvailabilityUnknown {
		t.Fatalf("capability = %+v, want unknown %s after the replacement generation measured B", capability, scanner.CapabilityReasonTransportGenerationChanged)
	}
	if capability.Python3 != nil || capability.CLIOpenSSL != nil || capability.ChainMechanism != "" {
		t.Fatalf("capability = %+v, want the generation-1 observed facts withheld", capability)
	}
	for _, profile := range []string{scanner.EngineProfileLegacy, scanner.EngineProfileModernPQ} {
		if got := capability.Availability[profile]; got.State != scanner.ProfileAvailabilityUnknown ||
			got.Reason != scanner.CapabilityReasonTransportGenerationChanged {
			t.Fatalf("%s availability = %+v, want unknown %s", profile, got, scanner.CapabilityReasonTransportGenerationChanged)
		}
	}
}
