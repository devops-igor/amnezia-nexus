package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const scanCapabilityMissingPythonReply = `{"dig_available":false,"host_available":false,"native_chain_api":false,"native_tls13_x25519":"unknown","offers_hybrid_group":"unknown","openssl_cli_available":true,"openssl_cli_flags":"supported","openssl_cli_legacy_group":"unknown","openssl_cli_modern_pq_group":"unknown","openssl_cli_version":"3.0.13","python3_version":"","python_openssl_version":"","python_probe":"missing","status":"observed"}`

func (f *scanSSHExecFixture) rawCommandsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

func decodeHTTPCapabilityReport(t *testing.T, body []byte, status int) (scanner.ScanReport, *scanner.HostCapabilityReport) {
	t.Helper()
	if status != http.StatusOK {
		t.Fatalf("HTTP status = %d body=%s", status, body)
	}
	var report scanner.ScanReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("decode report: %v (%s)", err, body)
	}
	return report, report.HostCapability
}

func requireMissingPythonCapability(t *testing.T, capability *scanner.HostCapabilityReport) {
	t.Helper()
	if capability == nil {
		t.Fatal("failure response lost host_capability")
	}
	if capability.Status != scanner.HostCapabilityStatusObserved ||
		capability.ConfiguredProfile != scanner.EngineProfileLegacy ||
		capability.ConfiguredState != scanner.ProfileAvailabilityUnavailable {
		t.Fatalf("capability = %+v, want observed with unavailable configured legacy state", capability)
	}
	if capability.Python3 == nil || capability.Python3.Available || capability.Python3.Version != "" {
		t.Fatalf("capability python3 = %+v, want explicitly unavailable without an invented version", capability.Python3)
	}
	for _, profile := range []string{scanner.EngineProfileLegacy, scanner.EngineProfileModernPQ} {
		got := capability.Availability[profile]
		if got.State != scanner.ProfileAvailabilityUnavailable || got.Reason != scanner.CapabilityReasonPythonMissing {
			t.Fatalf("%s availability = %+v, want unavailable with %s", profile, got, scanner.CapabilityReasonPythonMissing)
		}
	}
	if capability.ChainMechanism != scanner.ChainMechanismUnknown {
		t.Fatalf("chain mechanism = %q, want unknown on the python-less shell fallback", capability.ChainMechanism)
	}
}

func requireCapabilityObservedLegacy(t *testing.T, capability *scanner.HostCapabilityReport) {
	t.Helper()
	if capability == nil || capability.Status != scanner.HostCapabilityStatusObserved ||
		capability.ConfiguredState != scanner.ProfileAvailabilityMeasurable ||
		capability.Availability[scanner.EngineProfileLegacy].State != scanner.ProfileAvailabilityMeasurable {
		t.Fatalf("capability = %+v, want observed legacy measurable", capability)
	}
}

func TestScanRealitySNIHTTPMissingPythonLiteralExclusions(t *testing.T) {
	t.Run("nonzero helper exit keeps capability on server_measurement_unavailable", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = "example.com"
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stderr: "sh: 1: python3: not found", exitCode: 127}
			case "measure":
				t.Errorf("missing python must not reach measure: %q", command)
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
			t.Errorf("unexpected helper command %q", command)
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		fixture.setCapabilityHandler(func(string, string) scanExecReply {
			return scanExecReply{stdout: scanCapabilityMissingPythonReply}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		w := realityScanRequest(t, h, fmt.Sprint(server.ID), "", false)
		report, capability := decodeHTTPCapabilityReport(t, w.Body.Bytes(), w.Code)
		if report.Outcome != scanner.OutcomeUnavailable || report.Reason != "server_measurement_unavailable" ||
			report.Scope != "" || len(report.Results) != 0 || !report.ScannedAt.IsZero() {
			t.Fatalf("report = %+v body=%s, want the original unavailable response without measurement", report, w.Body)
		}
		requireMissingPythonCapability(t, capability)
		if strings.Contains(w.Body.String(), "python3: not found") {
			t.Fatalf("failure response leaked remote helper stderr: %s", w.Body)
		}
		commands := fixture.rawCommandsSnapshot()
		if len(fixture.capabilityCommands()) != 1 || len(commands) < 2 || commands[0] != scanner.HostCapabilityCommand {
			t.Fatalf("commands = %v, want the capability observation before the helper resolve", commands)
		}
		if fixture.countMode("measure") != 0 || fixture.otherChannels.Load() != 0 {
			t.Fatalf("commands=%v otherChannels=%d, want zero measurements and no candidate dial", fixture.rawCommandsSnapshot(), fixture.otherChannels.Load())
		}
	})

	t.Run("healthy control measures and carries capability", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = "example.com"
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
		w := realityScanRequest(t, h, fmt.Sprint(server.ID), "", false)
		report, capability := decodeHTTPCapabilityReport(t, w.Body.Bytes(), w.Code)
		if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 {
			t.Fatalf("report = %+v body=%s, want one measured row", report, w.Body)
		}
		requireCapabilityObservedLegacy(t, capability)
		commands := fixture.rawCommandsSnapshot()
		if len(fixture.capabilityCommands()) != 1 || len(commands) < 3 || commands[0] != scanner.HostCapabilityCommand {
			t.Fatalf("commands = %v, want capability first then resolve and measure", commands)
		}
	})
}

func TestScanRealitySNIHTTPMissingPythonManagedInventory(t *testing.T) {
	setupManaged := func(t *testing.T, handle func(command, stdin string) scanExecReply) (*Handlers, *scanSSHExecFixture, *models.Server) {
		t.Helper()
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = "example.com"
		h.scanPanelLookup = func(_ context.Context, family, host string) ([]netip.Addr, error) {
			if family != "ip" || host != "managed.example.test" {
				return nil, fmt.Errorf("unexpected panel lookup %q %q", family, host)
			}
			return []netip.Addr{netip.MustParseAddr("11.0.0.1")}, nil
		}
		if _, err := db.CreateServer(t.Context(), &models.Server{
			Name: "managed-exclusion", Host: "managed.example.test", SSHPort: 22,
			SSHUser: "fixture", SSHPass: "fixture-credential",
		}); err != nil {
			t.Fatalf("create managed infrastructure row: %v", err)
		}
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, handle)
		server := registerScanSSHServer(t, db, sshAddr, signer)
		return h, fixture, server
	}

	t.Run("nonzero managed resolve keeps capability on managed_inventory_unavailable", func(t *testing.T) {
		h, fixture, server := setupManaged(t, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				if scanExecArg(command, 3) != "managed.example.test" {
					t.Errorf("unexpected resolve for %q", scanExecArg(command, 3))
				}
				return scanExecReply{stderr: "sh: 1: python3: not found", exitCode: 127}
			case "measure":
				t.Errorf("managed inventory failure must not reach measure: %q", command)
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
			t.Errorf("unexpected helper command %q", command)
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		fixture.setCapabilityHandler(func(string, string) scanExecReply {
			return scanExecReply{stdout: scanCapabilityMissingPythonReply}
		})
		w := realityScanRequest(t, h, fmt.Sprint(server.ID), "", false)
		report, capability := decodeHTTPCapabilityReport(t, w.Body.Bytes(), w.Code)
		if report.Outcome != scanner.OutcomeFailed || report.Reason != "managed_inventory_unavailable" ||
			len(report.Results) != 0 || !report.ScannedAt.IsZero() {
			t.Fatalf("report = %+v body=%s, want failed managed_inventory_unavailable with no measurement", report, w.Body)
		}
		requireMissingPythonCapability(t, capability)
		commands := fixture.rawCommandsSnapshot()
		if len(fixture.capabilityCommands()) != 1 || len(commands) < 2 ||
			commands[0] != scanner.HostCapabilityCommand || scanExecMode(commands[1]) != "resolve" {
			t.Fatalf("commands = %v, want capability observation before managed exclusion resolve", commands)
		}
		if fixture.countMode("measure") != 0 || fixture.otherChannels.Load() != 0 {
			t.Fatalf("commands=%v otherChannels=%d, want zero measurements and no candidate dial", fixture.rawCommandsSnapshot(), fixture.otherChannels.Load())
		}
	})

	t.Run("healthy managed control measures and carries capability", func(t *testing.T) {
		h, fixture, server := setupManaged(t, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				switch scanExecArg(command, 3) {
				case "managed.example.test":
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.2")}
				case "example.com":
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
				}
			case "measure":
				address := scanAddressFromMeasureCommand(command)
				if address != "11.0.0.4" {
					t.Errorf("measure address = %q, want only the unexcluded candidate", address)
				}
				return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(2, 3, 1))}
			}
			t.Errorf("unexpected helper command %q", command)
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		w := realityScanRequest(t, h, fmt.Sprint(server.ID), "", false)
		report, capability := decodeHTTPCapabilityReport(t, w.Body.Bytes(), w.Code)
		if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 ||
			report.Results[0].Domain != "example.com" || report.Results[0].Status != "ok" {
			t.Fatalf("report = %+v body=%s, want the healthy non-managed row measured", report, w.Body)
		}
		requireCapabilityObservedLegacy(t, capability)
		commands := fixture.rawCommandsSnapshot()
		if len(fixture.capabilityCommands()) != 1 || len(commands) < 4 || commands[0] != scanner.HostCapabilityCommand {
			t.Fatalf("commands = %v, want capability first, then managed exclusion resolve, candidate resolve and measure", commands)
		}
		if fixture.countMode("measure") != 3 || len(fixture.capabilityCommands()) != 1 {
			t.Fatalf("commands=%v, want one capability observation and the default three-observation candidate measurement series", fixture.rawCommandsSnapshot())
		}
	})
}
