package scanner

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type capabilityObservationStub struct {
	version  string
	helpBody string
	listBody string
}

func capabilityFlagArgs(flags []string) string {
	parts := make([]string, 0, len(flags))
	for _, flag := range flags {
		parts = append(parts, "'"+flag+"'")
	}
	return strings.Join(parts, " ")
}

func capabilityFlagsWithout(omit string) []string {
	out := make([]string, 0, len(capabilityRequiredSClientFlags))
	for _, flag := range capabilityRequiredSClientFlags {
		if flag != omit {
			out = append(out, flag)
		}
	}
	return out
}

func capabilityDefaultHelpBody() string {
	return "printf 'Usage: s_client [options] [host:port]\\n'; printf '%s\\n' " +
		capabilityFlagArgs(capabilityRequiredSClientFlags) + "; exit 0"
}

func capabilityWritePythonStub(t *testing.T, dir string) {
	t.Helper()
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("fixture prerequisite: python3 is required to exercise the capability producer: %v", err)
	}
	writeCapabilityExecutable(t, filepath.Join(dir, "python3"),
		"#!/bin/sh\nexec \""+realPython+"\" \"$@\"\n")
}

func capabilityWriteOpenSSLStub(t *testing.T, dir string, stub capabilityObservationStub) {
	t.Helper()
	helpBody := stub.helpBody
	if helpBody == "" {
		helpBody = capabilityDefaultHelpBody()
	}
	listBody := stub.listBody
	if listBody == "" {
		listBody = "printf 'list: Unknown option: -tls-groups\\n' >&2; exit 1"
	}
	version := stub.version
	if version == "" {
		version = "3.0.13"
	}
	script := "#!/bin/sh\ncase \"$1\" in\n" +
		"  version) printf 'OpenSSL " + version + " 1 Jan 2024 (Library: OpenSSL " + version + " 1 Jan 2024)\\n'; exit 0 ;;\n" +
		"  s_client)\n    if [ \"$2\" = \"-help\" ]; then\n      " + helpBody + "\n    fi\n    exit 1 ;;\n" +
		"  list)\n    " + listBody + "\n    ;;\n" +
		"esac\nexit 1\n"
	writeCapabilityExecutable(t, filepath.Join(dir, "openssl"), script)
}

func capabilityObservationToolDir(t *testing.T, python bool, stub capabilityObservationStub) string {
	t.Helper()
	dir := t.TempDir()
	if python {
		capabilityWritePythonStub(t, dir)
	}
	capabilityWriteOpenSSLStub(t, dir, stub)
	return dir
}

func capabilityObserve(t *testing.T, pythonSource, toolDir string, extraEnv ...string) HostCapabilityObservation {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "sh", "-s")
	cmd.Stdin = strings.NewReader(capabilityShellScript(pythonSource))
	cmd.Env = append(capabilityEnvWithPath(toolDir), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			t.Fatalf("capability script exit=%d stdout=%q stderr=%q", exitErr.ExitCode(), stdout.String(), stderr.String())
		}
		t.Fatalf("run capability script: %v (%s)", err, stderr.String())
	}
	observation, err := parseCapabilityReply([]byte(strings.TrimSpace(stdout.String())))
	if err != nil {
		t.Fatalf("parse capability reply %q: %v", stdout.String(), err)
	}
	return observation
}

func capabilityRequireUnknownChain(t *testing.T, observation HostCapabilityObservation) HostCapabilityReport {
	t.Helper()
	report := capabilityReportFor(t, EngineProfileLegacy, observation)
	if report.ChainMechanism != ChainMechanismUnknown {
		t.Fatalf("chain mechanism = %q, want unknown", report.ChainMechanism)
	}
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		got := report.Availability[profile]
		if got.State == ProfileAvailabilityMeasurable || got.State != ProfileAvailabilityUnknown {
			t.Fatalf("%s availability = %+v, want unknown rather than measurable or unavailable", profile, got)
		}
	}
	return report
}

func TestCapabilityCLIHelpRecognition(t *testing.T) {
	t.Run("nonzero diagnostic on stderr stays unknown", func(t *testing.T) {
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{
			version:  "3.0.13",
			helpBody: "printf 's_client: Error loading configuration file\\n' >&2; exit 1",
		})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli flags = %q, want unknown for a nonzero diagnostic", observation.CLIOpenSSLFlags)
		}
		capabilityRequireUnknownChain(t, observation)
	})
	t.Run("nonzero exit with complete matching help words stays unknown", func(t *testing.T) {
		help := "printf 'Usage: s_client [options]\\n'; printf '%s\\n' " +
			capabilityFlagArgs(capabilityRequiredSClientFlags) + "; exit 1"
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{version: "3.0.13", helpBody: help})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli flags = %q, want unknown when matching words arrive on a nonzero exit", observation.CLIOpenSSLFlags)
		}
		capabilityRequireUnknownChain(t, observation)
	})
	t.Run("truncated help output stays unknown", func(t *testing.T) {
		help := "printf 'Usage: s_client [options]\\n'; printf '%s\\n' " +
			capabilityFlagArgs(capabilityRequiredSClientFlags) + "; printf '%70000s\\n' ''; exit 0"
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{version: "3.0.13", helpBody: help})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli flags = %q, want unknown for output beyond the bounded limit", observation.CLIOpenSSLFlags)
		}
		capabilityRequireUnknownChain(t, observation)
	})
	t.Run("successful usage-less output stays unknown", func(t *testing.T) {
		help := "printf '%s\\n' " + capabilityFlagArgs(capabilityRequiredSClientFlags) + "; exit 0"
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{version: "3.0.13", helpBody: help})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli flags = %q, want unknown without a recognized help inventory", observation.CLIOpenSSLFlags)
		}
		capabilityRequireUnknownChain(t, observation)
	})
	t.Run("recognized complete inventory still reports a missing fixed flag", func(t *testing.T) {
		help := "printf 'Usage: s_client [options]\\n'; printf '%s\\n' " +
			capabilityFlagArgs(capabilityFlagsWithout("-msg")) + "; exit 0"
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{version: "3.0.13", helpBody: help})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnsupported {
			t.Fatalf("cli flags = %q, want unsupported for a complete inventory missing -msg", observation.CLIOpenSSLFlags)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.ChainMechanism != ChainMechanismNone {
			t.Fatalf("chain mechanism = %q, want none for the truly unsupported CLI", report.ChainMechanism)
		}
	})
}

func TestCapabilityCLIGroupObservation(t *testing.T) {
	t.Run("failed group listing with diagnostic stays unknown", func(t *testing.T) {
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{
			version:  "3.0.13",
			listBody: "printf 'list: Error loading configuration file\\n' >&2; exit 1",
		})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLILegacyGroup != capabilityCLIGroupUnknown || observation.CLIModernPQGroup != capabilityCLIGroupUnknown {
			t.Fatalf("group states = legacy %q modern %q, want both unknown for a failed listing",
				observation.CLILegacyGroup, observation.CLIModernPQGroup)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.ChainMechanism != ChainMechanismOpenSSLClient {
			t.Fatalf("chain mechanism = %q, want the deciding openssl client", report.ChainMechanism)
		}
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			got := report.Availability[profile]
			if got.State == ProfileAvailabilityMeasurable || got.State != ProfileAvailabilityUnknown {
				t.Fatalf("%s availability = %+v, want unknown group acceptance", profile, got)
			}
		}
	})
	t.Run("nonzero listing with plausible tokens stays unknown", func(t *testing.T) {
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{
			version:  "3.5.10",
			listBody: "printf 'x25519:X25519MLKEM768\\n'; exit 1",
		})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLILegacyGroup != capabilityCLIGroupUnknown || observation.CLIModernPQGroup != capabilityCLIGroupUnknown {
			t.Fatalf("group states = legacy %q modern %q, want both unknown for a nonzero listing",
				observation.CLILegacyGroup, observation.CLIModernPQGroup)
		}
	})
	t.Run("malformed successful listing stays unknown", func(t *testing.T) {
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{
			version:  "3.0.13",
			listBody: "printf 'not a group inventory !!!\\n'; exit 0",
		})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLILegacyGroup != capabilityCLIGroupUnknown || observation.CLIModernPQGroup != capabilityCLIGroupUnknown {
			t.Fatalf("group states = legacy %q modern %q, want both unknown for a malformed listing",
				observation.CLILegacyGroup, observation.CLIModernPQGroup)
		}
		capabilityRequireUnknownGroupAcceptance(t, observation)
	})
	t.Run("truncated group listing stays unknown", func(t *testing.T) {
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{
			version:  "3.0.13",
			listBody: "printf 'secp256r1:x25519:X25519MLKEM768'; printf '%70000s\\n' ''; exit 0",
		})
		observation := capabilityObserve(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), dir)
		if observation.CLILegacyGroup != capabilityCLIGroupUnknown || observation.CLIModernPQGroup != capabilityCLIGroupUnknown {
			t.Fatalf("group states = legacy %q modern %q, want both unknown for a truncated listing",
				observation.CLILegacyGroup, observation.CLIModernPQGroup)
		}
	})
}

func capabilityRequireUnknownGroupAcceptance(t *testing.T, observation HostCapabilityObservation) HostCapabilityReport {
	t.Helper()
	report := capabilityReportFor(t, EngineProfileLegacy, observation)
	if report.ChainMechanism != ChainMechanismOpenSSLClient {
		t.Fatalf("chain mechanism = %q, want the deciding openssl client", report.ChainMechanism)
	}
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		if got := report.Availability[profile]; got.State != ProfileAvailabilityUnknown {
			t.Fatalf("%s availability = %+v, want unknown", profile, got)
		}
	}
	return report
}

func TestCapabilityShellFallbackParity(t *testing.T) {
	t.Run("dash substring does not satisfy a fixed flag", func(t *testing.T) {
		flags := append(capabilityFlagsWithout("-msg"), "-msgfile")
		help := "printf 'Usage: s_client [options]\\n'; printf '%s\\n' " + capabilityFlagArgs(flags) + "; exit 0"
		dir := capabilityObservationToolDir(t, false, capabilityObservationStub{version: "3.0.13", helpBody: help})
		observation := capabilityObserve(t, capabilityPythonSource("", ""), dir)
		if observation.PythonProbe != capabilityPythonProbeMissing {
			t.Fatalf("python probe = %q, want missing shell fallback", observation.PythonProbe)
		}
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnsupported {
			t.Fatalf("cli flags = %q, want unsupported when only -msgfile is present", observation.CLIOpenSSLFlags)
		}
	})
	t.Run("nonzero diagnostic on stderr stays unknown", func(t *testing.T) {
		help := "printf '%s\\n' " + capabilityFlagArgs(capabilityRequiredSClientFlags) + " >&2; exit 1"
		dir := capabilityObservationToolDir(t, false, capabilityObservationStub{version: "3.0.13", helpBody: help})
		observation := capabilityObserve(t, capabilityPythonSource("", ""), dir)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli flags = %q, want unknown for a nonzero shell help diagnostic", observation.CLIOpenSSLFlags)
		}
	})
	t.Run("usage-less successful shell help stays unknown", func(t *testing.T) {
		help := "printf '%s\\n' " + capabilityFlagArgs(capabilityRequiredSClientFlags) + "; exit 0"
		dir := capabilityObservationToolDir(t, false, capabilityObservationStub{version: "3.0.13", helpBody: help})
		observation := capabilityObserve(t, capabilityPythonSource("", ""), dir)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli flags = %q, want unknown without a recognized shell help inventory", observation.CLIOpenSSLFlags)
		}
	})
}

func TestCapabilityNativeHybridOfferReasonToken(t *testing.T) {
	if CapabilityReasonHybridOfferUnknown != "hybrid_group_offer_unknown" {
		t.Fatalf("hybrid offer unknown reason = %q, want hybrid_group_offer_unknown", CapabilityReasonHybridOfferUnknown)
	}
	if CapabilityReasonHybridOfferMissing != "hybrid_group_not_offered" {
		t.Fatalf("hybrid offer missing reason = %q, want hybrid_group_not_offered", CapabilityReasonHybridOfferMissing)
	}
}

func TestCapabilityNativeGateReadiness(t *testing.T) {
	nativePrefix := "import ssl as _ssl\n" +
		"_ssl.OPENSSL_VERSION = \"OpenSSL 3.5.9 29 Sep 2026\"\n" +
		"_ssl.OPENSSL_VERSION_INFO = (3, 5, 0, 9, 0)\n" +
		"_ssl.SSLSocket.get_unverified_chain = lambda self: []\n"
	t.Run("normal native positive is measurable", func(t *testing.T) {
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{})
		observation := capabilityObserve(t, capabilityPythonSource(nativePrefix, ""), dir)
		if !observation.NativeChainAPI {
			t.Fatalf("observation = %+v, want the native chain API", observation)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.ChainMechanism != ChainMechanismNativeAPI ||
			report.ConfiguredState != ProfileAvailabilityMeasurable ||
			report.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
			t.Fatalf("report = %+v, want legacy measurable through a usable native gate", report)
		}
	})
	t.Run("policy-restricted TLS 1.2 cap is not measurable", func(t *testing.T) {
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{})
		config := filepath.Join(t.TempDir(), "capped.cnf")
		content := "openssl_conf = openssl_init\n\n[openssl_init]\nssl_conf = ssl_sect\n\n[ssl_sect]\nsystem_default = system_default_sect\n\n[system_default_sect]\nMinProtocol = TLSv1.3\nMaxProtocol = TLSv1.2\n"
		if err := os.WriteFile(config, []byte(content), 0o600); err != nil {
			t.Fatalf("write capped openssl config: %v", err)
		}
		observation := capabilityObserve(t, capabilityPythonSource(nativePrefix, ""), dir, "OPENSSL_CONF="+config)
		if !observation.NativeChainAPI {
			t.Fatalf("observation = %+v, want the native chain API still present", observation)
		}
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			report := capabilityReportFor(t, profile, observation)
			if report.ConfiguredState == ProfileAvailabilityMeasurable {
				t.Fatalf("%s configured state = %q, want not measurable under the TLS 1.2 cap", profile, report.ConfiguredState)
			}
			got := report.Availability[profile]
			if got.State == ProfileAvailabilityMeasurable || got.State != ProfileAvailabilityUnknown {
				t.Fatalf("%s availability = %+v, want unknown when the required native gate cannot be proven", profile, got)
			}
		}
	})
	t.Run("explicit not-offered gate is not measurable", func(t *testing.T) {
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{})
		override := "\ndef host_tls13_x25519_gate_state(host):\n    return \"not_offered\"\n"
		observation := capabilityObserve(t, capabilityPythonSource(nativePrefix, override), dir)
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if got := report.Availability[EngineProfileLegacy]; got.State != ProfileAvailabilityUnavailable {
			t.Fatalf("legacy availability = %+v, want unavailable when the native gate offers no X25519", got)
		}
		if report.ConfiguredState == ProfileAvailabilityMeasurable {
			t.Fatalf("configured state = %q, want not measurable", report.ConfiguredState)
		}
	})
}

func TestCapabilityReplyValidationAndRuntimeVersion(t *testing.T) {
	t.Run("invalid native gate state rejects the reply", func(t *testing.T) {
		reply := validCapabilityReply()
		reply["native_tls13_x25519"] = "maybe"
		if _, err := parseCapabilityReply([]byte(encodeCapabilityReply(t, reply))); err == nil {
			t.Fatal("reply with an unrecognized native gate state must be rejected")
		}
	})
	t.Run("python facts without python reject a native gate offer", func(t *testing.T) {
		reply := validCapabilityReply()
		reply["python_probe"] = "missing"
		reply["python3_version"] = ""
		reply["python_openssl_version"] = ""
		reply["native_chain_api"] = false
		reply["offers_hybrid_group"] = "unknown"
		reply["native_tls13_x25519"] = "offered"
		if _, err := parseCapabilityReply([]byte(encodeCapabilityReply(t, reply))); err == nil {
			t.Fatal("reply carrying a native gate offer without python must be rejected")
		}
	})
	t.Run("runtime OpenSSL string normalizes the full patch version", func(t *testing.T) {
		prefix := "import ssl as _ssl\n" +
			"_ssl.OPENSSL_VERSION = \"OpenSSL 3.5.9 29 Sep 2026\"\n" +
			"_ssl.OPENSSL_VERSION_INFO = (3, 5, 0, 9, 0)\n"
		dir := capabilityObservationToolDir(t, true, capabilityObservationStub{})
		observation := capabilityObserve(t, capabilityPythonSource(prefix, ""), dir)
		if observation.PythonOpenSSLVersion != "3.5.9" {
			t.Fatalf("python openssl version = %q, want the runtime 3.5.9 rather than the packed base 3.5.0", observation.PythonOpenSSLVersion)
		}
		if observation.CLIOpenSSLVersion != "3.0.13" {
			t.Fatalf("cli version = %q, want the separate CLI 3.0.13", observation.CLIOpenSSLVersion)
		}
	})
}
