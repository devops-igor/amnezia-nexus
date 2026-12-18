package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

func scanResultForDomain(t *testing.T, report *ScanReport, domain string) ScanResult {
	t.Helper()
	for _, row := range report.Results {
		if row.Domain == domain {
			return row
		}
	}
	t.Fatalf("report has no result for %q: %+v", domain, report.Results)
	return ScanResult{}
}

func testMeasureReplyJSON(t *testing.T, address string, connectMS, tlsMS int64) string {
	t.Helper()
	family := "ipv4"
	if netip.MustParseAddr(address).Is6() {
		family = "ipv6"
	}
	raw, err := json.Marshal(map[string]any{
		"status": "ok", "family": family, "measured_at": "2026-01-02T03:04:05.000Z",
		"attempts": 1, "connect_ms": connectMS, "tls_ms": tlsMS,
		"negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true,
		"alpn": "h2", "alpn_h2": true, "cert_valid": true, "cert_chain_bytes": 1200,
	})
	if err != nil {
		t.Fatalf("marshal measure reply: %v", err)
	}
	return string(raw)
}

func measureCommandAddress(command string) string {
	fields := strings.Fields(command)
	if len(fields) < 5 {
		return ""
	}
	return strings.Trim(fields[4], "'")
}

// The no-route Python fixture rejects only AF_INET6 connects with ENETUNREACH;
// family_available still succeeds, so the shipped helper emits its real
// attempts=1 family_unsupported reply without opening a socket.
const noRouteSocketPrefix = `import errno as _errno
import socket as _socket
_orig_socket = _socket.socket
class _NoRouteSocket:
    def __init__(self, family, *args, **kwargs):
        self._family = family
        self._inner = None if family == _socket.AF_INET6 else _orig_socket(family, *args, **kwargs)
    def connect(self, address):
        if self._family == _socket.AF_INET6:
            raise OSError(_errno.ENETUNREACH, "Network is unreachable")
        return self._inner.connect(address)
    def settimeout(self, value):
        if self._inner is not None:
            return self._inner.settimeout(value)
        return None
    def close(self):
        if self._inner is not None:
            return self._inner.close()
        return None
_socket.socket = _NoRouteSocket
`

func TestDeploymentHelperNoRouteKeepsHealthyIPv4Evidence(t *testing.T) {
	raw, code := runDeploymentScriptSource(t, noRouteSocketPrefix+deploymentProbeSource,
		[]string{"measure", "no-route.example.test", "2600::9", "443", "legacy", "1000"}, nil, "")
	if code != 0 {
		t.Fatalf("no-route helper exit=%d stdout=%q", code, raw)
	}
	var reply map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &reply); err != nil {
		t.Fatalf("decode no-route helper reply: %v (%q)", err, raw)
	}
	if reply["status"] != "family_unsupported" || reply["attempts"] != float64(1) {
		t.Fatalf("no-route helper reply = %v, want family_unsupported attempts=1", reply)
	}
	if _, present := reply["connect_ms"]; present {
		t.Fatalf("no-route reply fabricated a connect duration: %v", reply)
	}
	address := netip.MustParseAddr("2600::9")
	measurement, err := parseMeasureReply([]byte(strings.TrimSpace(raw)), address)
	if err != nil || measurement.Status != "family_unsupported" || measurement.Attempts != 1 ||
		measurement.Reason != "IPv6 is not available on the deployment host" {
		t.Fatalf("parsed no-route measurement=%+v err=%v", measurement, err)
	}

	probe := NewSSHDeploymentProbe(func(_ context.Context, command, _ string) (string, string, int, error) {
		target := measureCommandAddress(command)
		if target == "2600::9" {
			return strings.TrimSpace(raw), "", 0, nil
		}
		return testMeasureReplyJSON(t, target, 2, 3), "", 0, nil
	})
	deployment := &stubDeployment{
		resolve: func(_ context.Context, domain string) (ResolveObservation, error) {
			if domain == scanFixtureDomain {
				return answerObservation([]netip.Addr{netip.MustParseAddr("2600::9"), netip.MustParseAddr("11.0.0.1")}), nil
			}
			return answerObservation([]netip.Addr{netip.MustParseAddr("11.0.0.1")}), nil
		},
		measure: func(ctx context.Context, domain string, address netip.Addr, timeout time.Duration) (AddressMeasurement, error) {
			return probe.Measure(ctx, domain, address, timeout, EngineProfileLegacy)
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain, "second.example.test")
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || report.Outcome != OutcomePartial || len(report.Results) != 2 {
		t.Fatalf("report=%+v err=%v, want partial report with healthy sibling", report, err)
	}
	row := scanResultForDomain(t, report, scanFixtureDomain)
	if row.Status != "partial_evidence" || row.RTTMS == nil || *row.RTTMS != 5 || row.SampleCount != 2 || len(row.Addresses) != 2 {
		t.Fatalf("mixed row = %+v, want partial evidence retaining healthy IPv4 evidence at 5 ms over two attempts", row)
	}
	if row.Addresses[0].Address != "2600::9" || row.Addresses[0].Status != "family_unsupported" ||
		row.Addresses[0].Attempts != 1 || row.Addresses[0].ConnectMS != nil || row.Addresses[0].TLSMS != nil {
		t.Fatalf("IPv6 no-route observation = %+v", row.Addresses[0])
	}
	if row.Addresses[1].Address != "11.0.0.1" || row.Addresses[1].Status != "ok" {
		t.Fatalf("IPv4 observation = %+v", row.Addresses[1])
	}
	if len(row.UnsupportedFamilies) != 1 || row.UnsupportedFamilies[0] != "ipv6" {
		t.Fatalf("unsupported families = %v, want [ipv6]", row.UnsupportedFamilies)
	}
	sibling := scanResultForDomain(t, report, "second.example.test")
	if sibling.Status != "ok" || sibling.RTTMS == nil || *sibling.RTTMS != 5 {
		t.Fatalf("unrelated healthy candidate = %+v", sibling)
	}
}

// Distinct connect and TLS times are driven by the helper's own socket and
// TLS operations through a controlled clock: the first attempt connects in
// 101 ms and gets a TLS alert, the TLS 1.2 attribution attempt connects in
// 9 ms and completes at TLS 1.3 without deciding the gate, and the bounded
// P-256 attribution attempt connects in 7 ms and handshakes in 13 ms. The
// reported pair must belong to that deciding attempt.
const retryTimingPrefix = `import socket as _socket
import ssl as _ssl
import time as _time
if not hasattr(_ssl.SSLSocket, "get_unverified_chain"):
    _ssl.SSLSocket.get_unverified_chain = lambda self: []

class _Clock:
    now = 0.0

_clock = _Clock()
_time.monotonic = lambda: _clock.now
_connect_times = [0.101, 0.009, 0.007]
_connect_index = [0]
_wrap_index = [0]

class _FakeSock:
    def __init__(self, family, *args, **kwargs):
        self._closed = False
    def settimeout(self, value):
        pass
    def connect(self, address):
        _clock.now += _connect_times[_connect_index[0]]
        _connect_index[0] += 1
    def close(self):
        self._closed = True

class _FakeTLSSock:
    def version(self):
        return "TLSv1.3"
    def selected_alpn_protocol(self):
        return "h2"
    def getpeercert(self):
        return {"subject": "fixture"}
    def get_unverified_chain(self):
        return [b"x" * 1200]
    def close(self):
        pass

class _FakeBioStream:
    def __init__(self, outgoing):
        self._outgoing = outgoing
    def do_handshake(self):
        # Minimal ClientHello advertising the hybrid group, so the helper can
        # observe the offer of the effective context without a socket.
        self._outgoing.write(bytes.fromhex(
            "16030100390100003503030000000000000000000000000000000000"
            "00000000000000000000000000000000000213010100000a000a0006000411ec001d"
        ))

class _FakeContext:
    minimum_version = None
    def set_alpn_protocols(self, protocols):
        pass
    def set_ecdh_curve(self, curve):
        pass
    def wrap_bio(self, incoming, outgoing, server_hostname=None):
        return _FakeBioStream(outgoing)
    def wrap_socket(self, sock, server_hostname=None):
        attempt = _wrap_index[0]
        _wrap_index[0] += 1
        if attempt == 0:
            _clock.now += 0.004
            raise _ssl.SSLError("fixture alert")
        _clock.now += 0.013
        return _FakeTLSSock()

_socket.socket = _FakeSock
_ssl.create_default_context = lambda: _FakeContext()
`

func TestDeploymentHelperRetryTimingComesFromSelectedAttempt(t *testing.T) {
	raw, code := runDeploymentScriptSource(t, retryTimingPrefix+deploymentProbeSource,
		[]string{"measure", scanFixtureDomain, "11.0.0.1", "443", "legacy", "5000"}, nil, "")
	if code != 0 {
		t.Fatalf("retry helper exit=%d stdout=%q", code, raw)
	}
	trimmed := strings.TrimSpace(raw)
	if !strings.Contains(trimmed, `"connect_ms":7`) || !strings.Contains(trimmed, `"tls_ms":13`) ||
		strings.Contains(trimmed, `"connect_ms":101`) || strings.Contains(trimmed, `"connect_ms":9`) {
		t.Fatalf("retry helper reply = %s, want the deciding attempt's connect 7 and tls 13", trimmed)
	}
	address := netip.MustParseAddr("11.0.0.1")
	measurement, err := parseMeasureReply([]byte(trimmed), address)
	if err != nil {
		t.Fatalf("parse retry reply: %v", err)
	}
	if measurement.Status != "tls_failed" || measurement.Failure != "curve_incompatible" ||
		measurement.Attempts != 3 || measurement.ConnectMS == nil || *measurement.ConnectMS != 7 ||
		measurement.TLSMS == nil || *measurement.TLSMS != 13 || measurement.CurveInconclusive ||
		!measurement.NegotiationMeasured || measurement.X25519 || measurement.Curve != "P-256" {
		t.Fatalf("retry measurement = %+v, want attempts=3 connect=7 tls=13 from the deciding attribution attempt", measurement)
	}
	if total, ok := totalDuration(measurement); !ok || total != 20 {
		t.Fatalf("retry total duration = %d (ok=%v), want 20, not first connect + retry TLS", total, ok)
	}
	result := aggregateCandidate(scanFixtureDomain, candidateGeo{serverCountry: "US", candCountry: "US", serverASN: 714, candASN: 714, reason: "whole duration"}, []AddressMeasurement{measurement}, []netip.Addr{netip.MustParseAddr("11.0.0.1")}, nil, EngineProfileLegacy)
	if result.RTTMS == nil || *result.RTTMS != 20 {
		t.Fatalf("aggregate rtt_ms = %v, want the same-attempt wire total 20", result.RTTMS)
	}
	if result.Compatibility != CompatibilityProtocolIncompatible || result.Status != "tls_failed" {
		t.Fatalf("aggregate classification = %q/%q, want a conclusive protocol rejection", result.Status, result.Compatibility)
	}
	wire, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if !strings.Contains(string(wire), `"rtt_ms":20`) || strings.Contains(string(wire), `"rtt_ms":114`) {
		t.Fatalf("wire result = %s, want rtt_ms 20 from the retry attempt", wire)
	}
}

// A deliberately blocked resolver with no signal sent to the helper process:
// the supervisor process must terminate the work by its own budget.
const blockedResolverPrefix = `import socket as _socket
import time as _time
def _blocked(*args, **kwargs):
    _time.sleep(600)
_socket.getaddrinfo = _blocked
`

func TestDeploymentHelperBlocksResolverIsBounded(t *testing.T) {
	started := time.Now()
	stdout, code := runDeploymentScriptSource(t, blockedResolverPrefix+deploymentProbeSource,
		[]string{"resolve", "blocked.example.test", "150"}, nil, "")
	elapsed := time.Since(started)
	if code != 0 {
		t.Fatalf("blocked resolve exit=%d stdout=%q", code, stdout)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("blocked resolver took %s, want termination near the helper budget", elapsed)
	}
	if _, err := parseResolveReply([]byte(strings.TrimSpace(stdout))); !errors.Is(err, errCandidateDNS) {
		t.Fatalf("blocked resolver reply = %q (err=%v), want explicit dns_failed", stdout, err)
	}
	rejected, rejectedCode := runDeploymentScript(t, []string{"resolve", "example.test", "0"}, nil, "")
	if rejectedCode == 0 || !strings.Contains(rejected, `"status":"invalid_request"`) {
		t.Fatalf("zero resolve timeout exit=%d stdout=%q, want invalid_request", rejectedCode, rejected)
	}
}

// uncertainSocketPrefix makes AF_INET socket creation fail with a resource
// error that says nothing about the family. Only EAFNOSUPPORT and
// EPROTONOSUPPORT affirmatively make a family unavailable on the host.
const uncertainSocketPrefix = `import errno as _errno
import socket as _socket
import ssl as _ssl


class _FixtureSocket:
    def close(self):
        pass


def _fixture_socket(family, kind):
    if family == _socket.AF_INET6:
        raise OSError(_errno.EMFILE, "fixture file table exhausted")
    return _FixtureSocket()


def _fixture_lookup(host, port, family, kind):
    return [(family, kind, 0, "", ("11.0.0.2", port))]


_socket.socket = _fixture_socket
_socket.getaddrinfo = _fixture_lookup
`

func TestDeploymentHelperIndeterminateSocketErrorIsNotFamilyUnavailable(t *testing.T) {
	raw, code := runDeploymentScriptSource(t, uncertainSocketPrefix+deploymentProbeSource,
		[]string{"resolve", "example.test", "500"}, nil, "")
	if code != 0 {
		t.Fatalf("helper resolve exit=%d stdout=%q, want a completed per-family observation", code, raw)
	}
	if strings.Contains(raw, "family_unsupported") || strings.Contains(raw, "unsupported_families") {
		t.Fatalf("an indeterminate socket error was reported as an unavailable family: %q", raw)
	}
	observation, err := parseResolveReply([]byte(strings.TrimSpace(raw)))
	if err != nil {
		t.Fatalf("parse indeterminate socket reply: %v (%q)", err, raw)
	}
	if observation.IPv4Status != FamilyStatusAnswers || observation.IPv6Status != FamilyStatusError {
		t.Fatalf("observation=%+v, want ipv4=answers ipv6=error", observation)
	}
	if len(observation.UnsupportedFamilies()) != 0 {
		t.Fatalf("unsupported families=%v, want none for an unrelated socket error", observation.UnsupportedFamilies())
	}
}

func TestScanSNISessionCapacityRefusalStaysCandidateLocal(t *testing.T) {
	t.Run("resolve capacity refusal", func(t *testing.T) {
		deployment := &stubDeployment{
			resolve: func(_ context.Context, domain string) (ResolveObservation, error) {
				if domain == "refused.example.test" {
					return ResolveObservation{}, fmt.Errorf("%w: peer busy", ssh.ErrSessionUnavailable)
				}
				return answerObservation([]netip.Addr{scanFixtureAddress}), nil
			},
			measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				return deploymentOK(address, 2, 3), nil
			},
		}
		options := stubScanOptions(t, deployment, scanFixtureDomain, "refused.example.test")
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || report.Outcome != OutcomePartial || len(report.Results) != 2 {
			t.Fatalf("report=%+v err=%v, want partial report with healthy candidate kept", report, err)
		}
		healthy := scanResultForDomain(t, report, scanFixtureDomain)
		if healthy.Status != "ok" || healthy.RTTMS == nil || *healthy.RTTMS != 5 {
			t.Fatalf("healthy candidate = %+v, want preserved result", healthy)
		}
		refused := scanResultForDomain(t, report, "refused.example.test")
		if refused.Status != "measurement_unavailable" || refused.Reason != deploymentSessionUnavailableReason || refused.SampleCount != 0 {
			t.Fatalf("resolver-refused candidate = %+v, want candidate-local capacity refusal", refused)
		}
	})
	t.Run("measure capacity refusal", func(t *testing.T) {
		deployment := &stubDeployment{
			resolve: func(context.Context, string) (ResolveObservation, error) {
				return answerObservation([]netip.Addr{scanFixtureAddress}), nil
			},
			measure: func(_ context.Context, domain string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				if domain == "refused.example.test" {
					return AddressMeasurement{}, fmt.Errorf("%w: peer busy", ssh.ErrSessionUnavailable)
				}
				return deploymentOK(address, 2, 3), nil
			},
		}
		options := stubScanOptions(t, deployment, scanFixtureDomain, "refused.example.test")
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 2 {
			t.Fatalf("report=%+v err=%v", report, err)
		}
		healthy := scanResultForDomain(t, report, scanFixtureDomain)
		if healthy.Status != "ok" {
			t.Fatalf("healthy candidate = %+v, want preserved result", healthy)
		}
		refused := scanResultForDomain(t, report, "refused.example.test")
		if refused.Status != "measurement_unavailable" || refused.SampleCount != 1 ||
			len(refused.Addresses) != 1 || refused.Addresses[0].Status != "unavailable" ||
			refused.Addresses[0].Reason != deploymentSessionUnavailableReason {
			t.Fatalf("measurement-refused candidate = %+v, want candidate-local capacity refusal", refused)
		}
	})
}

func TestScanSNIReservesBothFamiliesUnderAddressCap(t *testing.T) {
	fiveV4 := []netip.Addr{
		netip.MustParseAddr("11.0.0.1"), netip.MustParseAddr("11.0.0.2"),
		netip.MustParseAddr("11.0.0.3"), netip.MustParseAddr("11.0.0.4"),
		netip.MustParseAddr("11.0.0.5"),
	}
	fourV4 := fiveV4[:4]
	mixed := append(append([]netip.Addr{}, fourV4...), netip.MustParseAddr("2600::9"))
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation(mixed), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return deploymentOK(address, 2, 3), nil
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.GeoDB = scanFixtureGeoDB()
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("mixed 4+1 report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	measured := deployment.measuredAddresses()
	if len(measured) != maxMeasuredAddresses || row.Status != "partial_evidence" || len(row.Addresses) != maxMeasuredAddresses {
		t.Fatalf("row=%+v measured=%v, want four tested addresses with partial destination evidence", row, measured)
	}
	var sawV4, sawV6 bool
	for _, address := range measured {
		if address.Is6() {
			sawV6 = true
		} else {
			sawV4 = true
		}
	}
	if !sawV6 || !sawV4 {
		t.Fatalf("measured addresses = %v, want both families represented under the cap", measured)
	}
	if len(row.UnsupportedFamilies) != 0 {
		t.Fatalf("unsupported families = %v, want none when both families measured", row.UnsupportedFamilies)
	}

	singleFamilyCases := []struct {
		name      string
		addresses []netip.Addr
		wantV6    bool
	}{
		{"five IPv4", fiveV4, false},
		{"five IPv6", []netip.Addr{
			netip.MustParseAddr("2600::1"), netip.MustParseAddr("2600::2"),
			netip.MustParseAddr("2600::3"), netip.MustParseAddr("2600::4"),
			netip.MustParseAddr("2600::5"),
		}, true},
	}
	for _, tc := range singleFamilyCases {
		t.Run(tc.name, func(t *testing.T) {
			single := &stubDeployment{
				resolve: func(context.Context, string) (ResolveObservation, error) {
					return answerObservation(tc.addresses), nil
				},
				measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
					return deploymentOK(address, 2, 3), nil
				},
			}
			singleOptions := stubScanOptions(t, single, scanFixtureDomain)
			singleOptions.GeoDB = geodb.NewGeoDBFromRanges(nil)
			singleReport, singleErr := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), singleOptions)
			if singleErr != nil || singleReport == nil || len(singleReport.Results) != 1 {
				t.Fatalf("single-family report=%+v err=%v", singleReport, singleErr)
			}
			singleMeasured := single.measuredAddresses()
			if len(singleMeasured) != maxMeasuredAddresses {
				t.Fatalf("single-family measured = %v, want %d", singleMeasured, maxMeasuredAddresses)
			}
			for _, address := range singleMeasured {
				if address.Is6() != tc.wantV6 {
					t.Fatalf("single-family measured %v mixed family", singleMeasured)
				}
			}
		})
	}
}
