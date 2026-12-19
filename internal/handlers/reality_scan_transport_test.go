package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

func scanResultForDomain(t *testing.T, report *scanner.ScanReport, domain string) scanner.ScanResult {
	t.Helper()
	for _, row := range report.Results {
		if row.Domain == domain {
			return row
		}
	}
	t.Fatalf("report has no result for %q: %+v", domain, report.Results)
	return scanner.ScanResult{}
}

// The handler-owned SSH transport runs the bounded helper with the deployment
// resolver's answer and measures the literal returned address. No direct-tcpip
// channel or panel-side probe is opened.
func TestScanRealitySNIServerSideMeasurement(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			if scanExecArg(command, 3) != "example.com" {
				t.Errorf("resolve domain = %q", scanExecArg(command, 3))
			}
			return scanExecReply{stdout: scanResolveJSON(t, "2600::9")}
		case "measure":
			if scanExecArg(command, 3) != "example.com" || scanExecArg(command, 4) != "2600::9" || scanExecArg(command, 5) != "443" {
				t.Errorf("measure command = %q, want example.com at literal 2600::9:443", command)
			}
			return scanExecReply{stdout: scanMeasureJSON(t, "2600::9", scanOKFields(5, 7, 1))}
		default:
			t.Errorf("unexpected helper command %q", command)
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, GeoDB: geodb.NewGeoDBFromRanges(nil), Timeout: 2 * time.Second,
	})
	if err != nil || report == nil || report.Outcome != scanner.OutcomeMeasured || report.Scope != scanner.ScopeDeploymentHost {
		t.Fatalf("report=%+v err=%v, want measured deployment-host scope", report, err)
	}
	row := scanResultForDomain(t, report, "example.com")
	if row.Status != "ok" || row.RTTMS == nil || *row.RTTMS != 12 || row.SampleCount != 1 || !row.NegotiationMeasured {
		t.Fatalf("row = %+v", row)
	}
	if len(row.Addresses) != 1 {
		t.Fatalf("addresses = %+v, want one tested address", row.Addresses)
	}
	address := row.Addresses[0]
	if address.Address != "2600::9" || address.Family != "ipv6" || address.Origin != scanner.OriginDeploymentHost ||
		address.Status != "ok" || address.MeasuredAt.IsZero() || address.ConnectMS == nil || *address.ConnectMS != 5 ||
		address.TLSMS == nil || *address.TLSMS != 7 {
		t.Fatalf("address observation = %+v", address)
	}
	if fixture.countMode("resolve") != 1 || fixture.countMode("measure") != 1 {
		t.Fatalf("helper commands = %v, want one resolve and one measure", fixture.commandsSnapshot())
	}
	if fixture.sessionChannels.Load() != 3 || fixture.otherChannels.Load() != 0 {
		t.Fatalf("SSH channels session=%d other=%d, want one capability observation plus resolve/measure exec sessions",
			fixture.sessionChannels.Load(), fixture.otherChannels.Load())
	}
	if len(fixture.capabilityCommands()) != 1 {
		t.Fatalf("capability commands = %v, want exactly one scan-start observation", fixture.capabilityCommands())
	}
	var measureCommand string
	for _, command := range fixture.commandsSnapshot() {
		if scanExecMode(command) == "measure" {
			measureCommand = command
		}
	}
	if script := fixture.scriptFor(measureCommand); !strings.Contains(script, "def measure(") || !strings.Contains(script, "family_unsupported") {
		t.Fatalf("helper source was not delivered on exec stdin: %q", script[:min(len(script), 120)])
	}
	// The scan response keeps the existing result fields and adds native
	// per-address evidence.
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	for _, fragment := range []string{
		`"scope":"deployment_host_native"`, `"address":"2600::9"`, `"origin":"deployment_host"`,
		`"connect_ms":5`, `"tls_ms":7`, `"measured_at":`,
	} {
		if !strings.Contains(string(raw), fragment) {
			t.Fatalf("wire report missing %s: %s", fragment, raw)
		}
	}
}

func TestScanRealitySNIRejectsReservedIPv6BeforeMeasurement(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		if scanExecMode(command) == "resolve" {
			return scanExecReply{stdout: scanResolveJSON(t, "3001::9")}
		}
		t.Errorf("unsafe resolved address reached helper mode %q", scanExecMode(command))
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"reserved.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, GeoDB: geodb.NewGeoDBFromRanges(nil), Timeout: 2 * time.Second,
	})
	if err != nil || report == nil || report.Outcome != scanner.OutcomeNoCompatibleTarget || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "rejected_destination" || row.SampleCount != 0 || len(row.Addresses) != 0 {
		t.Fatalf("reserved IPv6 row = %+v", row)
	}
	if fixture.countMode("measure") != 0 || fixture.countMode("resolve") != 1 || fixture.otherChannels.Load() != 0 {
		t.Fatalf("commands=%v otherChannels=%d, want only the resolve exec", fixture.commandsSnapshot(), fixture.otherChannels.Load())
	}
}

// A stalled helper session for one candidate must not close the shared SSH
// transport: the healthy next candidate still measures on the same connection.
func TestScanRealitySNIStalledExecKeepsHealthyCandidate(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t,
		func(command string) bool {
			return scanExecMode(command) == "measure" && strings.Contains(command, "slow.example.test")
		},
		func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				if strings.Contains(command, "slow.example.test") {
					return scanExecReply{stdout: scanResolveJSON(t, "2600::a")}
				}
				return scanExecReply{stdout: scanResolveJSON(t, "2600::b")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, "2600::b", scanOKFields(2, 3, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"slow.example.test", "example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, Concurrency: 1, Timeout: 700 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if err != nil || report == nil || report.Outcome != scanner.OutcomePartial || len(report.Results) != 2 {
		t.Fatalf("stalled exec report=%+v err=%v, want partial with two rows", report, err)
	}
	healthy := scanResultForDomain(t, report, "example.com")
	if healthy.Status != "ok" || healthy.SampleCount != 1 || healthy.RTTMS == nil || *healthy.RTTMS != 5 {
		t.Fatalf("healthy row = %+v, want one selectable ok measurement on the same transport", healthy)
	}
	stalled := scanResultForDomain(t, report, "slow.example.test")
	if stalled.Status != "measurement_unavailable" || stalled.SampleCount != 1 || !strings.Contains(stalled.Reason, "timed out") {
		t.Fatalf("stalled row = %+v, want explicit unavailable timeout", stalled)
	}
	if len(stalled.Addresses) != 1 || stalled.Addresses[0].Status != "unavailable" ||
		stalled.Addresses[0].ConnectMS != nil || stalled.Addresses[0].TLSMS != nil {
		t.Fatalf("stalled address = %+v, want explicit unavailable durations", stalled.Addresses)
	}
	if fixture.countMode("measure") != 2 || fixture.otherChannels.Load() != 0 {
		t.Fatalf("commands=%v otherChannels=%d", fixture.commandsSnapshot(), fixture.otherChannels.Load())
	}
}

func TestScanRealitySNICancelClosesStalledTransport(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t,
		func(command string) bool {
			return scanExecMode(command) == "measure"
		},
		func(command, _ string) scanExecReply {
			if scanExecMode(command) == "resolve" {
				return scanExecReply{stdout: scanResolveJSON(t, "2600::a")}
			}
			return scanExecReply{}
		})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"slow.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type result struct {
		report *scanner.ScanReport
		err    error
	}
	done := make(chan result, 1)
	go func() {
		report, err := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, Concurrency: 1, Timeout: 10 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		done <- result{report: report, err: err}
	}()
	fixture.waitForCommand(t, "measure 'slow.example.test'")
	started := time.Now()
	cancel()
	select {
	case res := <-done:
		if elapsed := time.Since(started); elapsed > 3*time.Second {
			t.Fatalf("canceled scan took %s to return", elapsed)
		}
		if res.err != nil || res.report == nil || res.report.Outcome != scanner.OutcomeFailed || len(res.report.Results) != 1 {
			t.Fatalf("canceled scan result = %+v err=%v", res.report, res.err)
		}
		row := res.report.Results[0]
		if row.Status == "ok" || row.RTTMS != nil {
			t.Fatalf("canceled row = %+v", row)
		}
		for _, address := range row.Addresses {
			if address.Status == "ok" || address.ConnectMS != nil || address.TLSMS != nil {
				t.Fatalf("canceled address fabricated observation: %+v", address)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled scan did not return promptly")
	}
	select {
	case <-fixture.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("scan transport did not close after cancellation")
	}
}

func TestScanRealitySNIHelperUnavailableIsExplicit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reply  scanExecReply
		marker string
	}{
		{"helper missing", scanExecReply{stderr: "PRIVATE_MARKER_STDERR", exitCode: 127}, "PRIVATE_MARKER_STDERR"},
		{"malformed output", scanExecReply{stdout: "not-json PRIVATE_MARKER_OUTPUT", exitCode: 0}, "PRIVATE_MARKER_OUTPUT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db, cfg := setupTestHandlers(t)
			cfg.RealityScanDomains = "example.com"
			fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
				return tc.reply
			})
			server := registerScanSSHServer(t, db, sshAddr, signer)
			w := realityScanRequest(t, h, fmt.Sprint(server.ID), "", false)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d body=%s", w.Code, w.Body)
			}
			var report scanner.ScanReport
			if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
				t.Fatalf("decode report: %v", err)
			}
			if report.Outcome != scanner.OutcomeUnavailable || report.Reason != "server_measurement_unavailable" ||
				report.Scope != "" || len(report.Results) != 0 || !report.ScannedAt.IsZero() {
				t.Fatalf("report = %+v body=%s, want explicit unavailable without measurement evidence", report, w.Body)
			}
			if strings.Contains(w.Body.String(), tc.marker) || strings.Contains(w.Body.String(), "fallback") || strings.Contains(w.Body.String(), "warning") {
				t.Fatalf("unavailable response leaked helper detail or fallback: %s", w.Body)
			}
			if fixture.countMode("measure") != 0 || fixture.otherChannels.Load() != 0 {
				t.Fatalf("commands=%v otherChannels=%d, want one failed resolve exec only", fixture.commandsSnapshot(), fixture.otherChannels.Load())
			}
		})
	}
}

func TestScanRealitySNIMixedFamiliesAndIPv6Only(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			if strings.Contains(command, "mixed.example.test") {
				return scanExecReply{stdout: scanResolveJSON(t, "2600::9", "11.0.0.1")}
			}
			return scanExecReply{stdout: scanResolveJSON(t, "2600::a")}
		case "measure":
			address := scanAddressFromMeasureCommand(command)
			if address == "11.0.0.1" {
				return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: scanMeasureJSON(t, address, scanFamilyUnsupportedFields())}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"mixed.example.test", "v6only.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if err != nil || report == nil || len(report.Results) != 2 {
		t.Fatalf("mixed family report=%+v err=%v", report, err)
	}
	mixed := scanResultForDomain(t, report, "mixed.example.test")
	if mixed.Status != "partial_evidence" || mixed.RTTMS == nil || *mixed.RTTMS != 5 || len(mixed.Addresses) != 2 ||
		!strings.Contains(mixed.Reason, "1 of 2 resolved addresses") {
		t.Fatalf("mixed row = %+v, want partial destination evidence retaining the IPv4 observation", mixed)
	}
	if mixed.Addresses[0].Status != "family_unsupported" || mixed.Addresses[1].Status != "ok" ||
		len(mixed.UnsupportedFamilies) != 1 || mixed.UnsupportedFamilies[0] != "ipv6" {
		t.Fatalf("mixed addresses=%+v unsupported=%v", mixed.Addresses, mixed.UnsupportedFamilies)
	}
	v6Only := scanResultForDomain(t, report, "v6only.example.test")
	if v6Only.Status != "family_unsupported" || !strings.Contains(v6Only.Reason, "IPv6 is not available") ||
		v6Only.RTTMS != nil || v6Only.SampleCount != 1 || len(v6Only.Addresses) != 1 {
		t.Fatalf("IPv6-only row = %+v", v6Only)
	}
	if v6Only.Addresses[0].Status != "family_unsupported" || v6Only.Addresses[0].ConnectMS != nil || v6Only.Addresses[0].TLSMS != nil {
		t.Fatalf("IPv6-only address = %+v", v6Only.Addresses)
	}
	if fixture.countMode("measure") != 3 {
		t.Fatalf("measure commands = %d, want 3 bounded address measurements", fixture.countMode("measure"))
	}
	wire, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if !strings.Contains(string(wire), `"addresses":[`) || !strings.Contains(string(wire), `"unsupported_families":["ipv6"]`) {
		t.Fatalf("wire report missing address evidence: %s", wire)
	}
}
