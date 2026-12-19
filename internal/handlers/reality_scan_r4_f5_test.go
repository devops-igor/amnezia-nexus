package handlers

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const hostTerminalNoDataProof = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 7\n" +
	";; flags: qr rd ra; QUERY: 1\n\n" +
	";; AUTHORITY SECTION:\n" +
	"example.test. 60 IN SOA ns.example.test. hostmaster.example.test. 1 7200 900 1209600 86400\n\n"

const hostUnprovenNoDataReply = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 7\n" +
	";; flags: qr rd ra; QUERY: 1\n\n"

// perFamilyFixturePrefix scripts only the Python socket seam the helper uses:
// IPv6 sockets report EAFNOSUPPORT like an IPv4-only deployment host, while the
// IPv4 resolver behaviour is selected per test arm.
func perFamilyFixturePrefix(ipv4Mode string) string {
	return fmt.Sprintf(`import errno as _errno
import socket as _socket
import ssl as _ssl

_fixture_mode = %q


class _FixtureSocket:
    def close(self):
        pass


def _fixture_socket(family, kind):
    if family == _socket.AF_INET6:
        raise OSError(_errno.EAFNOSUPPORT, "fixture IPv6 sockets unavailable")
    if _fixture_mode == "socket_error":
        raise OSError(_errno.EMFILE, "fixture file table exhausted")
    return _FixtureSocket()


def _fixture_lookup(host, port, family, kind):
    if host == "candidate.example.test.":
        raise _socket.gaierror(_socket.EAI_NODATA, "fixture authoritative no A for candidate")
    if host == "managed.example.test.":
        if _fixture_mode == "eai_nodata":
            raise _socket.gaierror(_socket.EAI_NODATA, "fixture authoritative no A")
        if _fixture_mode == "eai_again":
            raise _socket.gaierror(_socket.EAI_AGAIN, "fixture uncertain DNS")
        if _fixture_mode == "empty":
            return []
        return [(family, kind, 0, "", ("11.0.0.2", port))]
    if host == "healthy.example.test.":
        return [(family, kind, 0, "", ("11.0.0.3", port))]
    return []


_socket.socket = _fixture_socket
_socket.getaddrinfo = _fixture_lookup
`, ipv4Mode)
}

// stdin-helper -> strict decoder -> handler exclusion -> native measurement
// fixture. The deployment resolver sees proven no A for the managed name and
// no IPv6 sockets on the host; unrelated eligible IPv4 still measures once.
func TestScanRealitySNIManagedNamePerFamilyStatuses(t *testing.T) {
	t.Run("proven no A plus IPv6 socket unsupported keeps unrelated IPv4 measurable", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		var panelLookups atomic.Int32
		h.scanPanelLookup = func(_ context.Context, family, host string) ([]netip.Addr, error) {
			if family != "ip" || host != "managed.example.test" {
				return nil, fmt.Errorf("unexpected panel lookup %q %q", family, host)
			}
			panelLookups.Add(1)
			// The panel sees an AAAA record for the managed name; it is not a
			// remedy for the deployment resolver's terminal no-A proof.
			return []netip.Addr{netip.MustParseAddr("2600::23")}, nil
		}
		prefix := perFamilyFixturePrefix("eai_nodata")
		var (
			managedResolveRaw string
			hostProofs        atomic.Int32
			measures          atomic.Int32
		)
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, source string) scanExecReply {
			if scanExecMode(command) == "resolve" {
				reply := runScanResolveHelper(t, prefix, command, source)
				if scanExecArg(command, 3) == "managed.example.test" {
					managedResolveRaw = reply.stdout
				}
				return reply
			}
			if scanExecMode(command) == "measure" {
				measures.Add(1)
				address := scanAddressFromMeasureCommand(command)
				if strings.Contains(address, ":") {
					t.Errorf("IPv6 address reached measurement: %q", command)
				}
				return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(2, 3, 1))}
			}
			return scanResearchHostCommand(t, command, &hostProofs)
		})
		if _, err := db.CreateServer(t.Context(), &models.Server{
			Name: "managed", Host: "managed.example.test", SSHPort: 22,
			SSHUser: "fixture", SSHPass: "fixture-credential",
		}); err != nil {
			t.Fatalf("create managed infrastructure row: %v", err)
		}
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"healthy.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		if scanErr != nil || report == nil {
			t.Fatalf("report=%+v err=%v", report, scanErr)
		}
		if report.Outcome != scanner.OutcomePartial || len(report.Results) != 1 {
			t.Fatalf("report=%+v, want one diagnostic IPv4 candidate with unverified IPv6 DNS coverage", report)
		}
		healthy := scanResultForDomain(t, report, "healthy.example.test")
		if healthy.Status != "partial_evidence" || healthy.RTTMS == nil || *healthy.RTTMS != 5 || healthy.SampleCount != 1 ||
			len(healthy.ResolvedIPs) != 1 || healthy.ResolvedIPs[0] != "11.0.0.3" ||
			len(healthy.Addresses) != 1 || healthy.Addresses[0].Address != "11.0.0.3" {
			t.Fatalf("healthy row = %+v, want one real literal-IP IPv4 observation", healthy)
		}
		if measures.Load() != 1 || fixture.countMode("measure") != 1 {
			t.Fatalf("measure commands=%v, want exactly one unrelated IPv4 measurement and no IPv6 dial", fixture.commandsSnapshot())
		}
		if panelLookups.Load() != 1 || fixture.countMode("resolve") != 2 || hostProofs.Load() == 0 {
			t.Fatalf("panel lookups=%d commands=%v hostProofs=%d", panelLookups.Load(), fixture.commandsSnapshot(), hostProofs.Load())
		}
		// Decode the actual helper bytes captured from the run with the same
		// confirmation seam to assert the typed per-family statuses.
		probe := scanner.NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return managedResolveRaw, "", 0, nil
		}).WithHostCommandRunner(func(_ context.Context, command string) (string, string, int, error) {
			if strings.Contains(command, "command -v") {
				return "/usr/bin/host\n", "", 0, nil
			}
			return hostTerminalNoDataProof, "", 0, nil
		})
		observation, decodeErr := probe.Resolve(t.Context(), "managed.example.test")
		if decodeErr != nil || observation.IPv4Status != scanner.FamilyStatusNoData ||
			observation.IPv6Status != scanner.FamilyStatusUnsupported || len(observation.Addresses) != 0 {
			t.Fatalf("decoded observation=%+v err=%v, want ipv4=no_data ipv6=unsupported", observation, decodeErr)
		}
	})

	t.Run("candidate unknown family terminal proof uses the candidate confirmation path", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		prefix := perFamilyFixturePrefix("eai_nodata")
		var hostProofs atomic.Int32
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, source string) scanExecReply {
			if scanExecMode(command) == "resolve" {
				return runScanResolveHelper(t, prefix, command, source)
			}
			if scanExecMode(command) == "measure" {
				t.Errorf("no-address candidate reached measurement: %q", command)
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
			if strings.Contains(command, "command -v") {
				return scanExecReply{stdout: "/usr/bin/host\n"}
			}
			if strings.Contains(command, "host -v -t A") {
				hostProofs.Add(1)
				return scanExecReply{stdout: hostTerminalNoDataProof}
			}
			t.Errorf("unexpected command %q", command)
			return scanExecReply{stdout: "", exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"candidate.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		if scanErr != nil || report == nil || len(report.Results) != 1 || report.Results[0].SampleCount != 0 {
			t.Fatalf("report=%+v err=%v, want one unmeasured row", report, scanErr)
		}
		row := report.Results[0]
		if row.Status != "family_unsupported" || len(row.Addresses) != 0 || fixture.countMode("measure") != 0 {
			t.Fatalf("row=%+v commands=%v, want no measurement after terminal negative confirmation", row, fixture.commandsSnapshot())
		}
		if hostProofs.Load() != 1 {
			t.Fatalf("host proof commands=%d, want one confirmation on the candidate path", hostProofs.Load())
		}
	})

	controls := []struct {
		name    string
		mode    string
		proof   string
		crafted string
	}{
		{name: "ambiguous empty without proof", mode: "empty", proof: hostUnprovenNoDataReply},
		{name: "EAI_AGAIN query error", mode: "eai_again", proof: hostTerminalNoDataProof},
		{name: "unrelated socket error", mode: "socket_error", proof: hostTerminalNoDataProof},
		{name: "contradictory status and answer", mode: "crafted", proof: hostTerminalNoDataProof,
			crafted: `{"status":"ok","answers":[{"address":"11.0.0.2","family":"ipv4"}],"families":{"ipv4":"no_data","ipv6":"unsupported"}}`},
		{name: "over cap answers", mode: "crafted", proof: hostTerminalNoDataProof,
			crafted: overCapResolveReply(t)},
	}
	for _, tc := range controls {
		t.Run(tc.name, func(t *testing.T) {
			h, db, _ := setupTestHandlers(t)
			h.scanPanelLookup = func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("2600::23")}, nil
			}
			prefix := perFamilyFixturePrefix(tc.mode)
			var measures atomic.Int32
			fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, source string) scanExecReply {
				if scanExecMode(command) == "resolve" {
					if scanExecArg(command, 3) == "managed.example.test" && tc.crafted != "" {
						return scanExecReply{stdout: tc.crafted}
					}
					return runScanResolveHelper(t, prefix, command, source)
				}
				if scanExecMode(command) == "measure" {
					measures.Add(1)
					return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
				}
				if strings.Contains(command, "command -v") {
					return scanExecReply{stdout: "/usr/bin/host\n"}
				}
				return scanExecReply{stdout: tc.proof}
			})
			if _, err := db.CreateServer(t.Context(), &models.Server{
				Name: "managed", Host: "managed.example.test", SSHPort: 22,
				SSHUser: "fixture", SSHPass: "fixture-credential",
			}); err != nil {
				t.Fatalf("create managed infrastructure row: %v", err)
			}
			server := registerScanSSHServer(t, db, sshAddr, signer)
			inventory, err := scanner.AdmitTargets([]string{"healthy.example.test"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
				Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
			})
			if scanErr != nil || report == nil || report.Outcome != scanner.OutcomeFailed ||
				report.Reason != "managed_inventory_unavailable" || len(report.Results) != 0 {
				t.Fatalf("report=%+v err=%v, want failed managed_inventory_unavailable with no results", report, scanErr)
			}
			if measures.Load() != 0 || fixture.countMode("measure") != 0 {
				t.Fatalf("measure commands=%v, want zero candidate measurements on fail-closed inventory", fixture.commandsSnapshot())
			}
		})
	}
}

func scanResearchHostCommand(t *testing.T, command string, proofs *atomic.Int32) scanExecReply {
	t.Helper()
	if strings.Contains(command, "command -v") {
		return scanExecReply{stdout: "/usr/bin/host\n"}
	}
	if strings.Contains(command, "host -v -t A") {
		proofs.Add(1)
		return scanExecReply{stdout: hostTerminalNoDataProof}
	}
	t.Errorf("unexpected non-helper command %q", command)
	return scanExecReply{stdout: "", exitCode: 2}
}

func overCapResolveReply(t *testing.T) string {
	t.Helper()
	answers := make([]string, 0, maxManagedScanAnswers+1)
	for i := 0; i <= maxManagedScanAnswers; i++ {
		answers = append(answers, fmt.Sprintf(`{"address":"11.0.1.%d","family":"ipv4"}`, i))
	}
	return `{"status":"ok","answers":[` + strings.Join(answers, ",") + `],"families":{"ipv4":"answers","ipv6":"unsupported"}}`
}
