package handlers

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ipv4OnlyHostPrefix scripts only the Python socket surface the shipped helper
// uses: AF_INET6 socket creation fails like a host with IPv6 disabled, and the
// resolver answers come from a fixed table. No real lookup or dial happens.
func ipv4OnlyHostPrefix(ipv4Only, unknownManaged bool) string {
	unknown := "set()"
	if unknownManaged {
		unknown = `{"managed.example.test."}`
	}
	pythonBool := func(value bool) string {
		if value {
			return "True"
		}
		return "False"
	}
	return fmt.Sprintf(`import errno as _errno
import socket as _socket
import ssl as _ssl

_fixture_ipv4_only = %s
_fixture_unknown = %s
_fixture_answers = {
    "managed.example.test.": "11.0.0.2",
    "managed-alias.example.test.": "11.0.0.2",
    "healthy.example.test.": "11.0.0.3",
}


class _FixtureSocket:
    def close(self):
        pass


def _fixture_socket(family, kind):
    if family == _socket.AF_INET6 and _fixture_ipv4_only:
        raise OSError(_errno.EAFNOSUPPORT, "fixture IPv6 sockets unavailable")
    return _FixtureSocket()


def _fixture_lookup(host, port, family, kind):
    if host in _fixture_unknown:
        raise _socket.gaierror(_socket.EAI_AGAIN, "fixture uncertain DNS")
    if family == _socket.AF_INET6:
        raise _socket.gaierror(_socket.EAI_NONAME, "fixture no AAAA")
    return [(family, kind, 0, "", (_fixture_answers[host], port))]


_socket.socket = _fixture_socket
_socket.getaddrinfo = _fixture_lookup
`, pythonBool(ipv4Only), unknown)
}

// runScanResolveHelper runs the shipped helper source each exec command
// delivered on stdin, with the socket seams above applied in front of it.
func runScanResolveHelper(t *testing.T, prefix, command, source string) scanExecReply {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	helper := exec.CommandContext(ctx, "python3", "-", "resolve", scanExecArg(command, 3), scanExecArg(command, 4))
	helper.Stdin = strings.NewReader(prefix + source)
	var stderr strings.Builder
	helper.Stderr = &stderr
	raw, err := helper.Output()
	if err != nil {
		t.Errorf("fixture helper resolve %q: %v (%s)", command, err, stderr.String())
		return scanExecReply{exitCode: 2}
	}
	return scanExecReply{stdout: string(raw)}
}

// A host that cannot open IPv6 sockets still resolves and measures usable IPv4
// on the deployment side. The managed hostname's complete IPv4 answer must keep
// its exclusion without the unavailable family turning the whole inventory
// unknown, while a managed IPv4 view that really is unknown still refuses.
func TestScanRealitySNIManagedNameOnIPv4OnlyHost(t *testing.T) {
	for _, tc := range []struct {
		name          string
		ipv4Only      bool
		unknownManage bool
	}{
		{"ipv4-only host keeps usable IPv4", true, false},
		{"unknown managed IPv4 still refuses", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db, _ := setupTestHandlers(t)
			var panelLookups atomic.Int32
			h.scanPanelLookup = func(_ context.Context, family, host string) ([]netip.Addr, error) {
				if family != "ip" || host != "managed.example.test" {
					return nil, fmt.Errorf("unexpected panel lookup %q %q", family, host)
				}
				panelLookups.Add(1)
				return []netip.Addr{netip.MustParseAddr("11.0.0.1")}, nil
			}
			prefix := ipv4OnlyHostPrefix(tc.ipv4Only, tc.unknownManage)
			var managedMeasures, healthyMeasures atomic.Int32
			fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, source string) scanExecReply {
				switch scanExecMode(command) {
				case "resolve":
					return runScanResolveHelper(t, prefix, command, source)
				case "measure":
					address := scanAddressFromMeasureCommand(command)
					switch address {
					case "11.0.0.2":
						managedMeasures.Add(1)
					case "11.0.0.3":
						healthyMeasures.Add(1)
					}
					return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(2, 3, 1))}
				}
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			})
			if _, err := db.CreateServer(t.Context(), &models.Server{
				Name: "managed", Host: "managed.example.test", SSHPort: 22,
				SSHUser: "fixture", SSHPass: "fixture-credential",
			}); err != nil {
				t.Fatalf("create managed infrastructure row: %v", err)
			}
			server := registerScanSSHServer(t, db, sshAddr, signer)
			inventory, err := scanner.AdmitTargets([]string{"managed-alias.example.test", "healthy.example.test"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
				Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
			})
			if scanErr != nil || report == nil {
				t.Fatalf("report=%+v err=%v", report, scanErr)
			}
			if tc.unknownManage {
				if report.Outcome != scanner.OutcomeFailed || report.Reason != "managed_inventory_unavailable" || len(report.Results) != 0 {
					t.Fatalf("unknown managed IPv4 report = %+v, want failed managed_inventory_unavailable", report)
				}
				if fixture.countMode("measure") != 0 || managedMeasures.Load() != 0 || healthyMeasures.Load() != 0 {
					t.Fatalf("unknown managed IPv4 commands=%v, want zero measurements", fixture.commandsSnapshot())
				}
				return
			}
			if report.Outcome != scanner.OutcomePartial || len(report.Results) != 2 {
				t.Fatalf("IPv4-only report = %+v, want partial with two rows", report)
			}
			alias := scanResultForDomain(t, report, "managed-alias.example.test")
			if alias.Status != "rejected_destination" || alias.SampleCount != 0 || len(alias.Addresses) != 0 {
				t.Fatalf("managed alias = %+v, want rejection before measurement", alias)
			}
			healthy := scanResultForDomain(t, report, "healthy.example.test")
			if healthy.Status != "partial_evidence" || healthy.RTTMS == nil || *healthy.RTTMS != 5 || healthy.SampleCount != 1 {
				t.Fatalf("healthy IPv4 = %+v, want one measurement without claiming IPv6 DNS coverage", healthy)
			}
			if managedMeasures.Load() != 0 || healthyMeasures.Load() != 1 {
				t.Fatalf("measure calls managed=%d healthy=%d, want zero to the managed alias and one healthy IPv4 measurement",
					managedMeasures.Load(), healthyMeasures.Load())
			}
			if panelLookups.Load() != 1 || fixture.countMode("resolve") != 3 || fixture.countMode("measure") != 1 {
				t.Fatalf("panel lookups=%d commands=%v, want one panel lookup, one managed exclusion resolve, two candidate resolves and one measure",
					panelLookups.Load(), fixture.commandsSnapshot())
			}
			if script := fixture.scriptFor(fixture.commandsSnapshot()[0]); !strings.Contains(script, "def measure(") {
				t.Fatalf("helper source was not delivered to the resolve exec: %q", script[:min(len(script), 80)])
			}
		})
	}
}

// The first candidate holds its helper session for its whole budget. Healthy
// candidates queued behind it must run their own budgets and be measured
// inside the unexpired whole-scan deadline instead of expiring in the queue.
func TestScanRealitySNIQueuedCandidatesKeepBudgetsAfterHeldFirstSession(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t,
		func(command string) bool {
			return scanExecMode(command) == "resolve" && scanExecArg(command, 3) == "a.example.test"
		},
		func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				switch scanExecArg(command, 3) {
				case "b.example.test":
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
				case "c.example.test":
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.6")}
				}
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
	fixture.setSessionCap(1)
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"a.example.test", "b.example.test", "c.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, Concurrency: 3, Timeout: 700 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if scanErr != nil || report == nil || len(report.Results) != 3 || ctx.Err() != nil {
		t.Fatalf("report=%+v err=%v outer=%v", report, scanErr, ctx.Err())
	}
	stalled := scanResultForDomain(t, report, "a.example.test")
	if stalled.Status != "dns_failed" || stalled.SampleCount != 0 || len(stalled.Addresses) != 0 {
		t.Fatalf("held first candidate = %+v, want an explicit resolution failure with no measurement", stalled)
	}
	for _, domain := range []string{"b.example.test", "c.example.test"} {
		row := scanResultForDomain(t, report, domain)
		if row.Status != "ok" || row.RTTMS == nil || *row.RTTMS != 5 || row.SampleCount != 1 {
			t.Fatalf("healthy sibling %s = %+v, want one measured ok result", domain, row)
		}
	}
	if fixture.countMode("resolve") != 3 || fixture.countMode("measure") != 2 {
		t.Fatalf("helper commands=%v, want three resolves and two measurements", fixture.commandsSnapshot())
	}
	active, maxActive, _ := fixture.sessionStats()
	if active != 0 || maxActive != 1 {
		t.Fatalf("session stats active=%d max=%d, want at most one live session", active, maxActive)
	}
}

// A started helper session that times out and whose peer retires it only after
// a delay must keep the connection's single session slot until that retirement
// completes, so the healthy next candidate still measures on the same
// connection instead of being refused.
func TestScanRealitySNICanceledStartedSessionKeepsLaneForHealthyNext(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	var stalledMeasures atomic.Int32
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			if scanExecArg(command, 3) == "stalled.example.test" {
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
			}
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
		case "measure":
			if scanExecArg(command, 3) == "stalled.example.test" {
				stalledMeasures.Add(1)
				// The peer accepted the command and retires its session only
				// after a delay, then reports the terminal result.
				time.Sleep(600 * time.Millisecond)
			}
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	fixture.setSessionCap(1)
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"stalled.example.test", "healthy.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, Concurrency: 2, Timeout: 200 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if scanErr != nil || report == nil || len(report.Results) != 2 || ctx.Err() != nil {
		t.Fatalf("report=%+v err=%v outer=%v", report, scanErr, ctx.Err())
	}
	stalled := scanResultForDomain(t, report, "stalled.example.test")
	if stalled.Status != "measurement_unavailable" || stalled.SampleCount != 1 ||
		len(stalled.Addresses) != 1 || stalled.Addresses[0].Status != "unavailable" ||
		stalled.Addresses[0].ConnectMS != nil || stalled.Addresses[0].TLSMS != nil {
		t.Fatalf("canceled started candidate = %+v, want explicit unavailable observation", stalled)
	}
	healthy := scanResultForDomain(t, report, "healthy.example.test")
	if healthy.Status != "ok" || healthy.RTTMS == nil || *healthy.RTTMS != 5 || healthy.SampleCount != 1 {
		t.Fatalf("healthy continuation = %+v, want one measured ok result on the same connection", healthy)
	}
	if stalledMeasures.Load() != 1 || fixture.countMode("measure") != 2 {
		t.Fatalf("measure commands=%v, want the canceled measure and the healthy continuation", fixture.commandsSnapshot())
	}
	active, maxActive, _ := fixture.sessionStats()
	if active != 0 || maxActive != 1 {
		t.Fatalf("session stats active=%d max=%d, want at most one live session", active, maxActive)
	}
}
