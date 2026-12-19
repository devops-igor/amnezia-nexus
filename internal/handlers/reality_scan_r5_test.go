package handlers

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func registerNamedPanelScanHandlers(
	t *testing.T,
	stall func(string) bool,
	handle func(command, stdin string) scanExecReply,
) (*Handlers, *scanSSHExecFixture, *models.Server) {
	t.Helper()
	h, db, cfg := setupTestHandlers(t)
	cfg.Host = "panel.example.test"
	cfg.RealityScanDomains = "example.com"
	h.scanPanelLookup = func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family != "ip" || host != "panel.example.test" {
			return nil, fmt.Errorf("unexpected panel lookup %q %q", family, host)
		}
		return []netip.Addr{netip.MustParseAddr("11.0.0.1")}, nil
	}
	fixture, addr, signer := startScanSSHExecFixture(t, stall, handle)
	server := registerScanSSHServer(t, db, addr, signer)
	return h, fixture, server
}

func namedPanelScanReply(t *testing.T, allowMeasure bool) func(command, stdin string) scanExecReply {
	t.Helper()
	return func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			switch scanExecArg(command, 3) {
			case "panel.example.test":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.2")}
			case "example.com":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
			}
		case "measure":
			if !allowMeasure {
				t.Errorf("unexpected candidate measurement %q", command)
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
			address := scanAddressFromMeasureCommand(command)
			if address != "11.0.0.4" {
				t.Errorf("measure address = %q, want the admitted literal 11.0.0.4", address)
			}
			return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(2, 3, 1))}
		}
		t.Errorf("unexpected helper command %q", command)
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	}
}

func TestScanRealitySNINamedInventoryPreflightRetirement(t *testing.T) {
	t.Run("healthy replacement rebuilds named exclusions and measures", func(t *testing.T) {
		stall := func(command string) bool { return command == scanner.HostCapabilityCommand }
		h, fixture, server := registerNamedPanelScanHandlers(t, stall, namedPanelScanReply(t, true))
		fixture.setSessionCap(1)
		w := realityScanRequest(t, h, fmt.Sprint(server.ID), `{"timeout_sec":1}`, false)
		report, capability := decodeHTTPCapabilityReport(t, w.Body.Bytes(), w.Code)
		if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 {
			t.Fatalf("report = %+v body=%s, want one measured row after a bounded replacement", report, w.Body)
		}
		row := scanResultForDomain(t, &report, "example.com")
		if row.Status != "ok" || row.Compatibility != scanner.CompatibilityCompatible {
			t.Fatalf("row = %+v, want compatible measurement on the replacement", row)
		}
		if capability == nil || capability.Status != scanner.HostCapabilityStatusUnknown ||
			capability.Reason != scanner.CapabilityReasonObservationTimeout ||
			capability.ConfiguredState != scanner.ProfileAvailabilityUnknown ||
			capability.ConfiguredProfile != scanner.EngineProfileLegacy {
			t.Fatalf("capability = %+v, want unknown observation_timeout on the bounded preflight", capability)
		}
		if fixture.connectionCount() != 2 {
			t.Fatalf("connections = %d, want the initial generation and one bounded replacement", fixture.connectionCount())
		}
		if got := fixture.capabilityCommands(); len(got) != 1 {
			t.Fatalf("capability commands = %v, want one bounded observation with no replay", got)
		}
		if got := fixture.capabilityCommandsForConnection(1); len(got) != 1 {
			t.Fatalf("generation 1 capability commands = %v, want the single observation", got)
		}
		if got := fixture.capabilityCommandsForConnection(2); len(got) != 0 {
			t.Fatalf("replacement capability commands = %v, want no preflight replay", got)
		}
		if got := fixture.commandsForConnection(1); len(got) != 0 {
			t.Fatalf("retired generation commands = %v, want no helper execution after the retiring preflight", got)
		}
		commands := fixture.commandsForConnection(2)
		if len(commands) != 5 ||
			scanExecMode(commands[0]) != "resolve" || scanExecArg(commands[0], 3) != "panel.example.test" ||
			scanExecMode(commands[1]) != "resolve" || scanExecArg(commands[1], 3) != "example.com" {
			t.Fatalf("replacement commands = %v, want rebuilt named exclusions before candidate resolve and bounded measurement series", commands)
		}
		for _, command := range commands[2:] {
			if scanExecMode(command) != "measure" || scanAddressFromMeasureCommand(command) != "11.0.0.4" {
				t.Fatalf("replacement commands = %v, want three bounded observations of the admitted address", commands)
			}
		}
		if fixture.countMode("measure") != 3 || fixture.otherChannels.Load() != 0 {
			t.Fatalf("commands=%v otherChannels=%d, want three measurements and no candidate dial",
				fixture.rawCommandsSnapshot(), fixture.otherChannels.Load())
		}
	})

	refusals := []struct {
		name   string
		stdout string
		stderr string
		code   int
	}{
		{name: "missing Python on replacement keeps managed inventory refusal", stderr: "sh: 1: python3: not found", code: 127},
		{name: "unusable named inventory on replacement keeps refusal",
			stdout: `{"status":"invalid_request"}`},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			stall := func(command string) bool { return command == scanner.HostCapabilityCommand }
			handle := func(command, _ string) scanExecReply {
				switch scanExecMode(command) {
				case "resolve":
					return scanExecReply{stdout: tc.stdout, stderr: tc.stderr, exitCode: tc.code}
				case "measure":
					t.Errorf("refused inventory must not reach measure: %q", command)
					return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
				}
				t.Errorf("unexpected helper command %q", command)
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
			h, fixture, server := registerNamedPanelScanHandlers(t, stall, handle)
			fixture.setSessionCap(1)
			w := realityScanRequest(t, h, fmt.Sprint(server.ID), `{"timeout_sec":1}`, false)
			report, capability := decodeHTTPCapabilityReport(t, w.Body.Bytes(), w.Code)
			if report.Outcome != scanner.OutcomeFailed || report.Reason != "managed_inventory_unavailable" ||
				len(report.Results) != 0 {
				t.Fatalf("report = %+v body=%s, want failed managed_inventory_unavailable with zero rows", report, w.Body)
			}
			if capability == nil || capability.Status != scanner.HostCapabilityStatusUnknown ||
				capability.Reason != scanner.CapabilityReasonObservationTimeout {
				t.Fatalf("capability = %+v, want the safe unknown observation_timeout diagnostic", capability)
			}
			if strings.Contains(w.Body.String(), "python3: not found") {
				t.Fatalf("failure response leaked remote helper stderr: %s", w.Body)
			}
			if fixture.connectionCount() != 2 || fixture.countMode("measure") != 0 || fixture.otherChannels.Load() != 0 {
				t.Fatalf("connections=%d commands=%v otherChannels=%d, want one bounded replacement and zero measurement",
					fixture.connectionCount(), fixture.rawCommandsSnapshot(), fixture.otherChannels.Load())
			}
			if got := fixture.capabilityCommands(); len(got) != 1 {
				t.Fatalf("capability commands = %v, want one bounded observation", got)
			}
		})
	}
}

func TestScanRealitySNICapabilityFenceAfterReplacementWithoutAdmission(t *testing.T) {
	for _, lostReplacementOpen := range []bool{false, true} {
		name := "healthy replacement invalidates generation positive and measures"
		if lostReplacementOpen {
			name = "replacement candidate OPEN failure fences the retired positive"
		}
		t.Run(name, func(t *testing.T) {
			handle := namedPanelScanReply(t, !lostReplacementOpen)
			h, fixture, server := registerNamedPanelScanHandlers(t, nil, handle)
			fixture.setSessionCap(1)
			fixture.loseOpenReply(func(connID, open int) (time.Duration, bool) {
				lose := connID == 1 && open == 3
				if lostReplacementOpen {
					lose = lose || (connID == 2 && open == 2)
				}
				return 50 * time.Millisecond, lose
			})
			w := realityScanRequest(t, h, fmt.Sprint(server.ID), "", false)
			got, capability := decodeHTTPCapabilityReport(t, w.Body.Bytes(), w.Code)
			if fixture.connectionCount() != 2 || len(fixture.capabilityCommands()) != 1 ||
				len(fixture.capabilityCommandsForConnection(1)) != 1 ||
				len(fixture.capabilityCommandsForConnection(2)) != 0 {
				t.Fatalf("connections=%d capability=%v, want one replacement with a single scan-start observation",
					fixture.connectionCount(), fixture.capabilityCommands())
			}
			replacementCommands := fixture.commandsForConnection(2)
			if len(replacementCommands) < 1 || scanExecMode(replacementCommands[0]) != "resolve" ||
				scanExecArg(replacementCommands[0], 3) != "panel.example.test" {
				t.Fatalf("replacement commands = %v, want complete named exclusions rebuilt before any candidate", replacementCommands)
			}
			if fixture.otherChannels.Load() != 0 {
				t.Fatalf("non-exec SSH channels = %d, want no candidate dial", fixture.otherChannels.Load())
			}
			if lostReplacementOpen {
				if got.Outcome != scanner.OutcomeUnavailable || got.Reason != "server_measurement_unavailable" ||
					len(got.Results) != 0 {
					t.Fatalf("report = %+v body=%s, want unavailable server_measurement_unavailable with zero rows", got, w.Body)
				}
				if len(replacementCommands) != 1 {
					t.Fatalf("replacement commands = %v, want only the rebuilt named exclusion before the failed candidate OPEN",
						replacementCommands)
				}
				if fixture.countMode("measure") != 0 {
					t.Fatalf("commands=%v, want zero measurement after failed replacement admission", fixture.rawCommandsSnapshot())
				}
			} else {
				if got.Outcome != scanner.OutcomeMeasured || len(got.Results) != 1 {
					t.Fatalf("report = %+v body=%s, want one measured row on the healthy replacement", got, w.Body)
				}
				row := scanResultForDomain(t, &got, "example.com")
				if row.Status != "ok" || row.Compatibility != scanner.CompatibilityCompatible {
					t.Fatalf("row = %+v, want compatible measurement on the healthy replacement", row)
				}
				if len(replacementCommands) != 5 || fixture.countMode("measure") != 3 {
					t.Fatalf("replacement commands = %v, want rebuilt exclusions, candidate resolve and three bounded observations", replacementCommands)
				}
			}
			if capability == nil || capability.Status != scanner.HostCapabilityStatusUnknown ||
				capability.Reason != scanner.CapabilityReasonTransportGenerationChanged ||
				capability.ConfiguredProfile != scanner.EngineProfileLegacy ||
				capability.ConfiguredState != scanner.ProfileAvailabilityUnknown {
				t.Fatalf("capability = %+v body=%s, want the retired generation's positive fenced as unknown %s",
					capability, w.Body, scanner.CapabilityReasonTransportGenerationChanged)
			}
			if capability.Python3 != nil || capability.CLIOpenSSL != nil || capability.ChainMechanism != "" {
				t.Fatalf("capability = %+v, want generation-1 observed facts withheld", capability)
			}
			for _, profile := range []string{scanner.EngineProfileLegacy, scanner.EngineProfileModernPQ} {
				availability := capability.Availability[profile]
				if availability.State != scanner.ProfileAvailabilityUnknown ||
					availability.Reason != scanner.CapabilityReasonTransportGenerationChanged {
					t.Fatalf("%s availability = %+v, want unknown %s", profile, availability,
						scanner.CapabilityReasonTransportGenerationChanged)
				}
			}
		})
	}
}
