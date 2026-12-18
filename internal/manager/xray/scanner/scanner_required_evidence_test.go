package scanner

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// noChainMeasurementStack scripted TLS stack completes a TLS 1.3 h2 handshake
// and offers the modern_pq hybrid group from its effective context, but has no
// get_unverified_chain() (the Python below 3.13 host shape) and no openssl
// client on PATH (the fallback mechanism is absent too): the presented
// certificate chain size cannot be measured.
const noChainMeasurementStack = `import shutil as _shutil
_shutil.which = lambda name: None
import socket as _socket
import ssl as _ssl
import time as _time
_ssl.OPENSSL_VERSION_INFO = (3, 5, 0, 0, 0)
_clock_now = [0.0]
_time.monotonic = lambda: _clock_now[0]
class _FakeSock:
    def __init__(self, family, *args, **kwargs):
        pass
    def settimeout(self, value):
        pass
    def connect(self, address):
        _clock_now[0] += 0.01
    def close(self):
        pass
class _FakeTLSSock:
    def version(self):
        return "TLSv1.3"
    def selected_alpn_protocol(self):
        return "h2"
    def getpeercert(self):
        return {"subject": "fixture"}
    def close(self):
        pass
class _FakeBioStream:
    def __init__(self, outgoing):
        self._outgoing = outgoing
    def do_handshake(self):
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
        return _FakeTLSSock()
_socket.socket = _FakeSock
_ssl.create_default_context = lambda: _FakeContext()
`

// TestHelperWithoutChainSizeIsInconclusive drives the shipped helper on a host
// stack that cannot measure the presented chain size through the whole
// deployment scan: the helper must not claim ok, and the candidate must be
// inconclusive (unknown capability), never compatible, selectable or rejected.
func TestHelperWithoutChainSizeIsInconclusive(t *testing.T) {
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		t.Run(profile, func(t *testing.T) {
			raw, code := runDeploymentScriptSource(t, noChainMeasurementStack+deploymentProbeSource,
				[]string{"measure", scanFixtureDomain, scanFixtureAddress.String(), "443", profile, "2000"}, nil, "")
			if code != 0 {
				t.Fatalf("helper %s exit=%d stdout=%q", profile, code, raw)
			}
			measurement, err := parseMeasureReply([]byte(strings.TrimSpace(raw)), scanFixtureAddress)
			if err != nil {
				t.Fatalf("parse helper reply: %v (%s)", err, raw)
			}
			if measurement.CertChainBytes != nil {
				t.Fatalf("helper measurement = %+v, want the chain size absent on this stack", measurement)
			}
			if measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" ||
				!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 {
				t.Fatalf("helper measurement = %+v, want an inconclusive tls_unavailable with the completed negotiation recorded", measurement)
			}
			if profile == EngineProfileModernPQ && !measurement.GroupUnobserved {
				t.Fatalf("modern_pq measurement = %+v, want the allowed unobserved group descriptor retained", measurement)
			}
			if !strings.Contains(measurement.Reason, "certificate chain") {
				t.Fatalf("reason = %q, want the unmeasured certificate chain named", measurement.Reason)
			}

			options := stubScanOptions(t, &stubDeployment{
				resolve: func(context.Context, string) (ResolveObservation, error) {
					return answerObservation([]netip.Addr{scanFixtureAddress}), nil
				},
				measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
					return measurement, nil
				},
			}, scanFixtureDomain)
			options.EngineProfile = profile
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("report=%+v err=%v", report, err)
			}
			row := report.Results[0]
			if row.Status == "ok" || row.Compatibility != CompatibilityUnknownCapability ||
				row.Compatibility.Rejected() || row.Compatibility == CompatibilityCompatible {
				t.Fatalf("row = %+v, want inconclusive unknown capability (never compatible or rejected)", row)
			}
			if report.Outcome == OutcomeMeasured || report.Outcome == OutcomeNoCompatibleTarget {
				t.Fatalf("outcome = %s, want an incomplete scan rather than a compatibility verdict", report.Outcome)
			}
			if !strings.Contains(row.Reason, "certificate chain") {
				t.Fatalf("row reason = %q, want the unmeasured certificate chain named", row.Reason)
			}
			if row.EngineProfile != profile {
				t.Fatalf("row engine_profile = %q, want %q", row.EngineProfile, profile)
			}
			fields := rawFirstResult(t, report)
			if string(fields["compatibility"]) != `"unknown_capability"` {
				t.Fatalf("wire compatibility = %s, want unknown_capability", fields["compatibility"])
			}
			if string(fields["status"]) == `"ok"` {
				t.Fatalf("wire status = %s, want a non-ok incomplete status", fields["status"])
			}
		})
	}
}

// TestOKMeasurementWithoutChainSizeIsInconclusive feeds the pre-correction
// helper shape (status ok, presented chain size absent) through the backend:
// the deployment scan must not report compatible or selectable for a required
// measurement the host did not provide.
func TestOKMeasurementWithoutChainSizeIsInconclusive(t *testing.T) {
	address := scanFixtureAddress
	raw := rawMeasureReply(t, address.String(), map[string]any{
		"status": "ok", "attempts": 1, "connect_ms": 2, "tls_ms": 3,
		"negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true,
		"alpn": "h2", "alpn_h2": true, "cert_valid": true,
	})
	measurement, err := parseMeasureReply(raw, address)
	if err != nil {
		t.Fatalf("an ok reply without chain size must stay a parseable host observation: %v", err)
	}
	if measurement.Status != "ok" || measurement.CertChainBytes != nil {
		t.Fatalf("measurement = %+v, want ok with the chain size absent", measurement)
	}
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		t.Run(profile, func(t *testing.T) {
			options := stubScanOptions(t, &stubDeployment{
				resolve: func(context.Context, string) (ResolveObservation, error) {
					return answerObservation([]netip.Addr{address}), nil
				},
				measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
					return measurement, nil
				},
			}, scanFixtureDomain)
			options.EngineProfile = profile
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("report=%+v err=%v", report, err)
			}
			row := report.Results[0]
			if row.Status != "measurement_unavailable" || row.Compatibility != CompatibilityUnknownCapability ||
				row.Compatibility.Rejected() || row.Compatibility == CompatibilityCompatible {
				t.Fatalf("row = %+v, want measurement_unavailable and unknown capability (never compatible or rejected)", row)
			}
			if !strings.Contains(row.Reason, "certificate chain") || !strings.Contains(row.Reason, profile) {
				t.Fatalf("row reason = %q, want the unmeasured chain and %s profile named", row.Reason, profile)
			}
			if report.Outcome == OutcomeMeasured || report.Outcome == OutcomeNoCompatibleTarget {
				t.Fatalf("outcome = %s, want an incomplete scan rather than a compatibility verdict", report.Outcome)
			}
			fields := rawFirstResult(t, report)
			if string(fields["compatibility"]) != `"unknown_capability"` || string(fields["status"]) == `"ok"` {
				t.Fatalf("wire class=%s status=%s, want non-ok unknown_capability", fields["compatibility"], fields["status"])
			}
		})
	}
}

// TestRequiredEvidenceKeepsShortAndOverLimitControls pins the positive and
// negative controls beside the missing-evidence arm: a measured short chain is
// compatible, an over-budget chain stays a conclusive protocol rejection, and
// the modern_pq unobserved group descriptor stays an allowed descriptor.
func TestRequiredEvidenceKeepsShortAndOverLimitControls(t *testing.T) {
	short := legacyMaxChainBytes - 100
	legacyOver := legacyMaxChainBytes + 1
	for _, tc := range []struct {
		name       string
		profile    string
		chain      *int
		unobserved bool
		want       Compatibility
	}{
		{name: "short legacy chain stays compatible", profile: EngineProfileLegacy, chain: &short, want: CompatibilityCompatible},
		{name: "short modern chain stays compatible", profile: EngineProfileModernPQ, chain: &short, want: CompatibilityCompatible},
		{name: "over-limit legacy chain stays protocol incompatible", profile: EngineProfileLegacy, chain: &legacyOver, want: CompatibilityProtocolIncompatible},
		{name: "modern unobserved group with a measured chain stays compatible", profile: EngineProfileModernPQ, chain: &short, unobserved: true, want: CompatibilityCompatible},
		{name: "legacy unobserved group is missing required evidence", profile: EngineProfileLegacy, chain: &short, unobserved: true, want: CompatibilityUnknownCapability},
	} {
		t.Run(tc.name, func(t *testing.T) {
			measurement := deploymentOK(scanFixtureAddress, 2, 3)
			measurement.CertChainBytes = tc.chain
			if tc.unobserved {
				measurement.Curve = ""
				measurement.X25519 = false
				measurement.GroupUnobserved = true
			}
			if got := deriveCompatibility(tc.profile, measurement.Status, []AddressMeasurement{measurement}); got != tc.want {
				t.Fatalf("deriveCompatibility(%s) = %q, want %q", tc.profile, got, tc.want)
			}
		})
	}
	if got := profileEvidenceFor("mystery_profile"); got != profileEvidenceByProfile[EngineProfileLegacy] {
		t.Fatalf("unknown profile requirements = %+v, want the strictest legacy requirements", got)
	}
}

// TestTunneledCompatibleResultRequiresMeasuredChain covers the tunneled probe
// origin's assembled result: a completed negotiation without the presented
// chain size is incomplete evidence, while the measured short chain stays
// compatible and an over-budget chain stays a conclusive rejection.
func TestTunneledCompatibleResultRequiresMeasuredChain(t *testing.T) {
	base := ProbeResult{Domain: scanFixtureDomain, TLS13: true, X25519: true, ALPN: "h2", Negotiated: true, Attempts: 1}
	geo := candidateGeo{serverCountry: "US", candCountry: "US", serverASN: 714, candASN: 714, reason: "same region"}
	chainResult := func(chain *int) ScanResult {
		probe := base
		probe.CertChainBytes = chain
		return compatibleScanResult(scanFixtureDomain, []string{scanFixtureAddress.String()}, geo,
			addressProbeOutcome{probe: probe, attempts: 1}, EngineProfileLegacy)
	}
	short := legacyMaxChainBytes - 100
	shortRow := chainResult(&short)
	if shortRow.Status != "ok" || shortRow.Compatibility != CompatibilityCompatible {
		t.Fatalf("short-chain tunneled row = %+v, want compatible", shortRow)
	}
	missingRow := chainResult(nil)
	if missingRow.Status != "measurement_unavailable" || missingRow.Compatibility != CompatibilityUnknownCapability ||
		missingRow.Compatibility.Rejected() || !strings.Contains(missingRow.Reason, "certificate chain") {
		t.Fatalf("missing-chain tunneled row = %+v, want incomplete unknown capability naming the chain", missingRow)
	}
	over := legacyMaxChainBytes + 1
	overRow := chainResult(&over)
	if overRow.Status != "tls_failed" || overRow.Compatibility != CompatibilityProtocolIncompatible ||
		!strings.Contains(overRow.Reason, "exceeds the 8192-byte") {
		t.Fatalf("over-budget tunneled row = %+v, want conclusive protocol rejection", overRow)
	}
}
