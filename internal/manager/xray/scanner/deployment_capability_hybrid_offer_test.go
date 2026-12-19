package scanner

import (
	"encoding/json"
	"testing"
)

// nativeHybridOfferPrefix is the Python 3.13+ native producer shape: the
// effective stack reports OpenSSL 3.5 and the native chain API. Each subtest
// supplies its own effective-context or ClientHello override on top of it.
const nativeHybridOfferPrefix = "import ssl as _ssl\n" +
	"_ssl.OPENSSL_VERSION = \"OpenSSL 3.5.9 29 Sep 2026\"\n" +
	"_ssl.OPENSSL_VERSION_INFO = (3, 5, 0, 9, 0)\n" +
	"_ssl.SSLSocket.get_unverified_chain = lambda self: []\n"

// capabilityNativeReport runs the shipped capability producer source with the
// given prefix and override through the real shell, parses its reply and
// builds the production report for modern_pq.
func capabilityNativeReport(t *testing.T, prefix, override string) HostCapabilityReport {
	t.Helper()
	env := capabilityStubEnv(t, capabilityToolEnv{python: true})
	observation := capabilityObservationFromScript(t, capabilityPythonSource(prefix, override), env)
	return capabilityReportFor(t, EngineProfileModernPQ, observation)
}

func capabilityPythonWire(t *testing.T, report HostCapabilityReport) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	python, ok := wire["python3"].(map[string]any)
	if !ok {
		t.Fatalf("report python3 wire = %#v, want an object", wire["python3"])
	}
	return python
}

func requireNativeGateOffered(t *testing.T, report HostCapabilityReport) {
	t.Helper()
	if python := capabilityPythonWire(t, report); python["native_tls13_x25519"] != capabilityCLIGroupOffered {
		t.Fatalf("python3 native gate = %#v, want %s", python["native_tls13_x25519"], capabilityCLIGroupOffered)
	}
}

// TestCapabilityNativeHybridObservationFailureStaysUnknown exercises a failed
// or unreadable hybrid-offer observation on the native path through the real
// producer and report. The gate context is positively offered in every arm, so
// modern_pq must stay unknown rather than claiming confirmed unavailability,
// while legacy remains measurable.
func TestCapabilityNativeHybridObservationFailureStaysUnknown(t *testing.T) {
	overrideBuildFailure := "\n_capability_real_build_tls_context = build_tls_context\n" +
		"def build_tls_context(min_version, curve):\n" +
		"    if curve is None:\n" +
		"        raise ssl.SSLError(\"effective hybrid context unavailable\")\n" +
		"    return _capability_real_build_tls_context(min_version, curve)\n"
	overrideUnreadableHello := "\n_capability_real_build_tls_context = build_tls_context\n" +
		"class _CapabilityUnreadableContext:\n" +
		"    def __init__(self, context):\n" +
		"        self._context = context\n" +
		"    def wrap_bio(self, *args, **kwargs):\n" +
		"        raise AttributeError(\"in-memory BIO unavailable\")\n" +
		"def build_tls_context(min_version, curve):\n" +
		"    context = _capability_real_build_tls_context(min_version, curve)\n" +
		"    if curve is None:\n" +
		"        return _CapabilityUnreadableContext(context)\n" +
		"    return context\n"
	cases := map[string]string{
		"effective hybrid context build raises":   overrideBuildFailure,
		"effective hybrid ClientHello unreadable": overrideUnreadableHello,
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			report := capabilityNativeReport(t, nativeHybridOfferPrefix, override)
			requireNativeGateOffered(t, report)
			if got := report.Availability[EngineProfileLegacy]; got.State != ProfileAvailabilityMeasurable {
				t.Fatalf("legacy availability = %+v, want measurable beside the unreadable hybrid offer", got)
			}
			modern := report.Availability[EngineProfileModernPQ]
			if modern.State != ProfileAvailabilityUnknown || modern.Reason != "hybrid_group_offer_unknown" {
				t.Fatalf("modern_pq availability = %+v, want unknown with hybrid_group_offer_unknown", modern)
			}
			if report.ConfiguredState != ProfileAvailabilityUnknown {
				t.Fatalf("configured modern_pq state = %q, want unknown", report.ConfiguredState)
			}
			python := capabilityPythonWire(t, report)
			if python["offers_hybrid_group"] != capabilityCLIGroupUnknown {
				t.Fatalf("python3 offers_hybrid_group = %#v, want unknown", python["offers_hybrid_group"])
			}
			if python["native_tls13_x25519"] != capabilityCLIGroupOffered {
				t.Fatalf("python3 native gate = %#v, want offered", python["native_tls13_x25519"])
			}
		})
	}
}

// TestCapabilityNativeHybridOfferControls pins the unchanged positive and
// confirmed-negative classifications plus the existing native gate outcomes.
func TestCapabilityNativeHybridOfferControls(t *testing.T) {
	t.Run("parsed effective offer with hybrid makes modern_pq measurable", func(t *testing.T) {
		override := "\ndef client_hello_groups(context, host):\n    return [0x001D, 0x11EC]\n"
		report := capabilityNativeReport(t, nativeHybridOfferPrefix, override)
		requireNativeGateOffered(t, report)
		if got := report.Availability[EngineProfileLegacy]; got.State != ProfileAvailabilityMeasurable {
			t.Fatalf("legacy availability = %+v, want measurable", got)
		}
		if got := report.Availability[EngineProfileModernPQ]; got.State != ProfileAvailabilityMeasurable || got.Reason != "" {
			t.Fatalf("modern_pq availability = %+v, want measurable", got)
		}
		if report.ConfiguredState != ProfileAvailabilityMeasurable {
			t.Fatalf("configured modern_pq state = %q, want measurable", report.ConfiguredState)
		}
	})
	t.Run("parsed effective offer without hybrid is confirmed unavailable", func(t *testing.T) {
		override := "\ndef client_hello_groups(context, host):\n    return [0x001D]\n"
		report := capabilityNativeReport(t, nativeHybridOfferPrefix, override)
		requireNativeGateOffered(t, report)
		if got := report.Availability[EngineProfileLegacy]; got.State != ProfileAvailabilityMeasurable {
			t.Fatalf("legacy availability = %+v, want measurable", got)
		}
		got := report.Availability[EngineProfileModernPQ]
		if got.State != ProfileAvailabilityUnavailable || got.Reason != CapabilityReasonHybridOfferMissing {
			t.Fatalf("modern_pq availability = %+v, want unavailable with %s", got, CapabilityReasonHybridOfferMissing)
		}
	})
	t.Run("version precondition below 3.5 is confirmed unavailable", func(t *testing.T) {
		prefix := "import ssl as _ssl\n" +
			"_ssl.OPENSSL_VERSION = \"OpenSSL 3.4.0 1 Jan 2026\"\n" +
			"_ssl.OPENSSL_VERSION_INFO = (3, 4, 0, 0, 0)\n" +
			"_ssl.SSLSocket.get_unverified_chain = lambda self: []\n"
		override := "\ndef client_hello_groups(context, host):\n    return [0x001D, 0x11EC]\n"
		report := capabilityNativeReport(t, prefix, override)
		requireNativeGateOffered(t, report)
		got := report.Availability[EngineProfileModernPQ]
		if got.State != ProfileAvailabilityUnavailable || got.Reason != CapabilityReasonHybridOfferMissing {
			t.Fatalf("modern_pq availability = %+v, want unavailable with %s", got, CapabilityReasonHybridOfferMissing)
		}
	})
	t.Run("native gate not offered keeps both profiles unavailable", func(t *testing.T) {
		override := "\ndef client_hello_groups(context, host):\n    return []\n"
		report := capabilityNativeReport(t, nativeHybridOfferPrefix, override)
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			got := report.Availability[profile]
			if got.State != ProfileAvailabilityUnavailable || got.Reason != CapabilityReasonNativeGateNotOffered {
				t.Fatalf("%s availability = %+v, want unavailable with %s", profile, got, CapabilityReasonNativeGateNotOffered)
			}
		}
	})
	t.Run("unreadable native gate keeps both profiles unknown", func(t *testing.T) {
		override := "\ndef build_tls_context(min_version, curve):\n    raise ssl.SSLError(\"gate context unavailable\")\n"
		report := capabilityNativeReport(t, nativeHybridOfferPrefix, override)
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			got := report.Availability[profile]
			if got.State != ProfileAvailabilityUnknown || got.Reason != CapabilityReasonNativeGateUnknown {
				t.Fatalf("%s availability = %+v, want unknown with %s", profile, got, CapabilityReasonNativeGateUnknown)
			}
		}
	})
}

// TestCapabilityNativeHybridOfferWireProvenance pins the tri-state helper and
// report field so the wire cannot report a failed observation as a confirmed
// absent hybrid offer.
func TestCapabilityNativeHybridOfferWireProvenance(t *testing.T) {
	cases := []struct {
		name     string
		override string
		want     string
	}{
		{name: "offered", override: "\ndef client_hello_groups(context, host):\n    return [0x001D, 0x11EC]\n", want: capabilityCLIGroupOffered},
		{name: "not offered", override: "\ndef client_hello_groups(context, host):\n    return [0x001D]\n", want: capabilityCLIGroupNotOffered},
		{name: "unknown", override: "\n_capability_gate_build = build_tls_context\n" +
			"def client_hello_groups(context, host):\n    return [0x001D, 0x11EC]\n" +
			"def build_tls_context(min_version, curve):\n" +
			"    if curve is None:\n" +
			"        raise ssl.SSLError(\"hybrid context unavailable\")\n" +
			"    return _capability_gate_build(min_version, curve)\n", want: capabilityCLIGroupUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := capabilityNativeReport(t, nativeHybridOfferPrefix, tc.override)
			python := capabilityPythonWire(t, report)
			if python["offers_hybrid_group"] != tc.want {
				t.Fatalf("python3 offers_hybrid_group = %#v, want %q", python["offers_hybrid_group"], tc.want)
			}
		})
	}
}
