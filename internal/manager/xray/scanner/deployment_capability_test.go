package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// capabilityToolEnv configures an isolated PATH directory holding only the
// stub tools a capability fixture wants visible. The capability script itself
// ships the same bytes to the host, so these fixtures exercise the real
// producer shell/python code without depending on host OpenSSL or DNS tools.
type capabilityToolEnv struct {
	python            bool
	pythonFailing     bool
	cli               bool
	cliVersion        string
	cliFlags          bool
	cliMissingFlag    string
	cliFlagsUnknown   bool
	cliGroups         string
	cliDelegate       string
	cliRejectModernPQ bool
	host              bool
	dig               bool
}

func writeCapabilityExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write fixture tool %s: %v", path, err)
	}
}

func capabilityStubFlags(env capabilityToolEnv) []string {
	flags := []string{
		"-msg", "-connect", "-servername", "-showcerts", "-nameopt",
		"-verify_hostname", "-verify_return_error", "-alpn", "-tls1_3",
	}
	if env.cliFlags {
		flags = append(flags, "-groups")
	}
	kept := make([]string, 0, len(flags))
	for _, flag := range flags {
		if env.cliMissingFlag != "" && flag == env.cliMissingFlag {
			continue
		}
		kept = append(kept, flag)
	}
	return kept
}

func capabilityStubEnv(t *testing.T, env capabilityToolEnv) string {
	t.Helper()
	dir := t.TempDir()
	if env.pythonFailing {
		writeCapabilityExecutable(t, filepath.Join(dir, "python3"), "#!/bin/sh\nexit 1\n")
	} else if env.python {
		realPython, err := exec.LookPath("python3")
		if err != nil {
			t.Fatalf("fixture prerequisite: python3 is required to exercise the capability producer: %v", err)
		}
		writeCapabilityExecutable(t, filepath.Join(dir, "python3"),
			"#!/bin/sh\nexec \""+realPython+"\" \"$@\"\n")
	}
	if env.cli {
		flags := ""
		for _, flag := range capabilityStubFlags(env) {
			flags += " '" + flag + "'"
		}
		version := env.cliVersion
		if version == "" {
			version = "3.0.13"
		}
		helpBranch := "      printf 'Usage: s_client [options] [host:port]\\n'; printf '%s\\n'" + flags + "; exit 0\n"
		if env.cliFlagsUnknown {
			helpBranch = "      exit 1\n"
		}
		delegateBranch := "    exit 1 ;;\n"
		if env.cliDelegate != "" {
			reject := ""
			if env.cliRejectModernPQ {
				reject = "      case \" $* \" in *\"X25519MLKEM768\"*) echo 'Error setting TLSv1.3 groups' >&2; exit 1 ;; esac\n"
			}
			delegateBranch = reject + "    exec \"" + env.cliDelegate + "\" \"$@\" ;;\n"
		}
		groupsBranch := "    printf 'list: Unknown option: -tls-groups\\n' >&2; exit 1 ;;\n"
		if env.cliGroups != "" {
			groupsBranch = "    if [ \"$2\" = \"-tls-groups\" ]; then printf '%s\\n' '" + env.cliGroups + "'; exit 0; fi\n" +
				"    printf 'list: Unknown option: -tls-groups\\n' >&2; exit 1 ;;\n"
		}
		script := "#!/bin/sh\ncase \"$1\" in\n" +
			"  version) printf 'OpenSSL " + version + " 1 Jan 2024 (Library: OpenSSL " + version + " 1 Jan 2024)\\n'; exit 0 ;;\n" +
			"  s_client)\n    if [ \"$2\" = \"-help\" ]; then\n" + helpBranch + "    fi\n" + delegateBranch + "  list)\n" + groupsBranch +
			"esac\nexit 1\n"
		writeCapabilityExecutable(t, filepath.Join(dir, "openssl"), script)
	}
	if env.host {
		writeCapabilityExecutable(t, filepath.Join(dir, "host"), "#!/bin/sh\nexit 1\n")
	}
	if env.dig {
		writeCapabilityExecutable(t, filepath.Join(dir, "dig"), "#!/bin/sh\nexit 1\n")
	}
	return dir
}

func capabilityEnvWithPath(dir string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "PATH=") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "PATH="+dir)
}

func runCapabilityScriptSource(t *testing.T, pythonSource, pathDir string) (string, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "sh", "-s")
	cmd.Stdin = strings.NewReader(capabilityShellScript(pythonSource))
	cmd.Env = capabilityEnvWithPath(pathDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.String(), exitErr.ExitCode()
	}
	t.Fatalf("run capability script: %v (%s)", err, stderr.String())
	return "", -1
}

func capabilityObservationFromScript(t *testing.T, pythonSource, pathDir string) HostCapabilityObservation {
	t.Helper()
	raw, code := runCapabilityScriptSource(t, pythonSource, pathDir)
	if code != 0 {
		t.Fatalf("capability script exit=%d stdout=%q", code, raw)
	}
	observation, err := parseCapabilityReply([]byte(strings.TrimSpace(raw)))
	if err != nil {
		t.Fatalf("parse capability reply %q: %v", raw, err)
	}
	return observation
}

// ubuntu2404CapabilityPrefix reproduces the round-5 Ubuntu 24.04 control
// shape: Python below 3.13 (no get_unverified_chain), OpenSSL 3.0 (cannot
// offer X25519MLKEM768), CLI OpenSSL present and prepared to carry the legacy
// s_client chain fallback.
const ubuntu2404CapabilityPrefix = `import ssl as _ssl
_ssl.OPENSSL_VERSION = "OpenSSL 3.0.13 30 Jan 2024"
_ssl.OPENSSL_VERSION_INFO = (3, 0, 0, 13, 0)
if hasattr(_ssl.SSLSocket, "get_unverified_chain"):
    delattr(_ssl.SSLSocket, "get_unverified_chain")
import sys as _sys
_sys.version_info = (3, 12, 3, "final", 0)
`

func capabilityReportFor(t *testing.T, profile string, observation HostCapabilityObservation) HostCapabilityReport {
	t.Helper()
	observedAt := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	return buildHostCapabilityReport(profile, observation, nil, observedAt)
}

func TestCapabilityProducerUbuntu2404Control(t *testing.T) {
	env := capabilityStubEnv(t, capabilityToolEnv{
		python: true, cli: true, cliVersion: "3.0.13", cliFlags: true, host: true,
	})
	raw, code := runCapabilityScriptSource(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), env)
	if code != 0 {
		t.Fatalf("capability producer exit=%d stdout=%q", code, raw)
	}
	if !strings.HasPrefix(strings.TrimSpace(raw), "{") || strings.Contains(strings.TrimSpace(raw), "\n") {
		t.Fatalf("capability reply = %q, want one single-line JSON object", raw)
	}
	observation, err := parseCapabilityReply([]byte(strings.TrimSpace(raw)))
	if err != nil {
		t.Fatalf("parse capability reply %q: %v", raw, err)
	}
	if observation.PythonProbe != capabilityPythonProbeOK ||
		observation.Python3Version != "3.12.3" ||
		observation.PythonOpenSSLVersion != "3.0.13" {
		t.Fatalf("python observation = %+v, want Python 3.12.3 linked to OpenSSL 3.0.13", observation)
	}
	if observation.NativeChainAPI || observation.OffersHybridGroup != capabilityCLIGroupNotOffered {
		t.Fatalf("python stack = %+v, want no native chain API and a definitive not_offered hybrid observation on the 24.04 control", observation)
	}
	if !observation.CLIOpenSSLAvailable || observation.CLIOpenSSLVersion != "3.0.13" ||
		observation.CLIOpenSSLFlags != capabilityCLIFlagsSupported ||
		observation.CLILegacyGroup != capabilityCLIGroupOffered ||
		observation.CLIModernPQGroup != capabilityCLIGroupNotOffered {
		t.Fatalf("cli observation = %+v, want the existing CLI deciding exchange and profile group acceptance diagnosed separately", observation)
	}
	if !observation.HostAvailable || observation.DigAvailable {
		t.Fatalf("terminal-negative tools = host %t dig %t, want host only", observation.HostAvailable, observation.DigAvailable)
	}

	legacyReport := capabilityReportFor(t, EngineProfileLegacy, observation)
	if legacyReport.Status != HostCapabilityStatusObserved || legacyReport.ChainMechanism != ChainMechanismOpenSSLClient {
		t.Fatalf("legacy report = %+v, want observed with the deciding openssl-client chain mechanism", legacyReport)
	}
	if legacyReport.ConfiguredProfile != EngineProfileLegacy || legacyReport.ConfiguredState != ProfileAvailabilityMeasurable {
		t.Fatalf("legacy report configured = %s/%s, want legacy measurable", legacyReport.ConfiguredProfile, legacyReport.ConfiguredState)
	}
	if got := legacyReport.Availability[EngineProfileLegacy]; got.State != ProfileAvailabilityMeasurable || got.Reason != "" {
		t.Fatalf("legacy availability = %+v, want measurable", got)
	}
	if got := legacyReport.Availability[EngineProfileModernPQ]; got.State != ProfileAvailabilityUnavailable ||
		got.Reason != CapabilityReasonHybridOfferMissing {
		t.Fatalf("modern_pq availability = %+v, want unavailable with %s", got, CapabilityReasonHybridOfferMissing)
	}
	if legacyReport.Python3 == nil || !legacyReport.Python3.Available ||
		legacyReport.Python3.Version != "3.12.3" || legacyReport.Python3.LinkedOpenSSLVersion != "3.0.13" ||
		legacyReport.Python3.NativeChainAPI || legacyReport.Python3.OffersHybridGroup != capabilityCLIGroupNotOffered {
		t.Fatalf("report python3 = %+v, want the normalized python and linked openssl facts", legacyReport.Python3)
	}
	if legacyReport.CLIOpenSSL == nil || !legacyReport.CLIOpenSSL.Available ||
		legacyReport.CLIOpenSSL.Version != "3.0.13" || legacyReport.CLIOpenSSL.SClientFlags != capabilityCLIFlagsSupported ||
		legacyReport.CLIOpenSSL.LegacyGroup != capabilityCLIGroupOffered ||
		legacyReport.CLIOpenSSL.ModernPQGroup != capabilityCLIGroupNotOffered {
		t.Fatalf("report cli = %+v, want the separate CLI diagnostics and profile group acceptance", legacyReport.CLIOpenSSL)
	}
	if legacyReport.TerminalNegative == nil || legacyReport.TerminalNegative.State != TerminalNegativeAvailable ||
		legacyReport.TerminalNegative.Tool != "host" || !legacyReport.TerminalNegative.HostAvailable ||
		legacyReport.TerminalNegative.DigAvailable {
		t.Fatalf("terminal-negative readout = %+v, want available through host", legacyReport.TerminalNegative)
	}

	modernReport := capabilityReportFor(t, EngineProfileModernPQ, observation)
	if modernReport.ConfiguredProfile != EngineProfileModernPQ ||
		modernReport.ConfiguredState != ProfileAvailabilityUnavailable {
		t.Fatalf("modern_pq report configured = %s/%s, want modern_pq unavailable without substitution",
			modernReport.ConfiguredProfile, modernReport.ConfiguredState)
	}
	if got := modernReport.Availability[EngineProfileLegacy]; got.State != ProfileAvailabilityMeasurable {
		t.Fatalf("modern_pq report legacy availability = %+v, want legacy still measurable", got)
	}

	encoded, err := json.Marshal(modernReport)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if strings.Contains(string(encoded), "1 Jan 2024") {
		t.Fatalf("report leaked raw remote version output: %s", encoded)
	}
}

func TestCapabilityProducerPythonMissingStillDiagnosesCLIAndDNSTools(t *testing.T) {
	env := capabilityStubEnv(t, capabilityToolEnv{
		cli: true, cliVersion: "3.0.13", cliFlags: true, dig: true,
	})
	observation := capabilityObservationFromScript(t, capabilityPythonSource("", ""), env)
	if observation.PythonProbe != capabilityPythonProbeMissing {
		t.Fatalf("python probe = %q, want missing without python3 on PATH", observation.PythonProbe)
	}
	if observation.Python3Version != "" || observation.PythonOpenSSLVersion != "" ||
		observation.NativeChainAPI || observation.OffersHybridGroup != capabilityCLIGroupUnknown {
		t.Fatalf("python observation = %+v, want no python facts when python3 is missing", observation)
	}
	if !observation.CLIOpenSSLAvailable || observation.CLIOpenSSLVersion != "3.0.13" ||
		observation.CLIOpenSSLFlags != capabilityCLIFlagsSupported ||
		observation.CLILegacyGroup != capabilityCLIGroupUnknown ||
		observation.CLIModernPQGroup != capabilityCLIGroupUnknown {
		t.Fatalf("cli observation = %+v, want the shell path to diagnose CLI version/flags and leave group states unknown", observation)
	}
	if observation.HostAvailable || !observation.DigAvailable {
		t.Fatalf("tools = host %t dig %t, want dig only", observation.HostAvailable, observation.DigAvailable)
	}
	report := capabilityReportFor(t, EngineProfileLegacy, observation)
	if report.Status != HostCapabilityStatusObserved || report.ChainMechanism != ChainMechanismUnknown {
		t.Fatalf("report = %+v, want observed with unknown chain mechanism", report)
	}
	if report.Python3 == nil || report.Python3.Available || report.Python3.Version != "" {
		t.Fatalf("report python3 = %+v, want explicitly unavailable", report.Python3)
	}
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		got := report.Availability[profile]
		if got.State != ProfileAvailabilityUnavailable || got.Reason != CapabilityReasonPythonMissing {
			t.Fatalf("%s availability = %+v, want unavailable with %s", profile, got, CapabilityReasonPythonMissing)
		}
	}
	if report.TerminalNegative == nil || report.TerminalNegative.State != TerminalNegativeAvailable ||
		report.TerminalNegative.Tool != "dig" {
		t.Fatalf("terminal-negative = %+v, want available through dig", report.TerminalNegative)
	}
}

func TestCapabilityProducerPythonUnusableStaysDiagnosable(t *testing.T) {
	env := capabilityStubEnv(t, capabilityToolEnv{
		pythonFailing: true, cli: true, cliVersion: "3.0.13", cliFlags: true,
	})
	observation := capabilityObservationFromScript(t, capabilityPythonSource("", ""), env)
	if observation.PythonProbe != capabilityPythonProbeFailed {
		t.Fatalf("python probe = %q, want failed for a present but unusable python3", observation.PythonProbe)
	}
	if !observation.CLIOpenSSLAvailable || observation.CLIOpenSSLVersion != "3.0.13" ||
		observation.CLILegacyGroup != capabilityCLIGroupUnknown ||
		observation.CLIModernPQGroup != capabilityCLIGroupUnknown {
		t.Fatalf("cli observation = %+v, want CLI diagnostics even when python cannot start", observation)
	}
	report := capabilityReportFor(t, EngineProfileModernPQ, observation)
	if report.ChainMechanism != ChainMechanismUnknown || report.ConfiguredState != ProfileAvailabilityUnavailable {
		t.Fatalf("report = %+v, want unknown chain mechanism and unavailable configured profile", report)
	}
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		if got := report.Availability[profile]; got.State != ProfileAvailabilityUnavailable ||
			got.Reason != CapabilityReasonPythonUnusable {
			t.Fatalf("%s availability = %+v, want unavailable with %s", profile, got, CapabilityReasonPythonUnusable)
		}
	}
	if report.Python3 == nil || !report.Python3.Available || report.Python3.Version != "" {
		t.Fatalf("report python3 = %+v, want present-but-unusable without an invented version", report.Python3)
	}
}

func TestCapabilityProducerChainMechanismMatrix(t *testing.T) {
	t.Run("unsupported CLI flags leave no chain route", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{
			python: true, cli: true, cliVersion: "1.0.2", cliFlags: false,
		})
		// No native chain API: remove it deterministically even on a 3.13+ host.
		prefix := "import ssl as _ssl\nif hasattr(_ssl.SSLSocket, \"get_unverified_chain\"):\n    delattr(_ssl.SSLSocket, \"get_unverified_chain\")\n"
		observation := capabilityObservationFromScript(t, capabilityPythonSource(prefix, ""), env)
		if observation.NativeChainAPI || observation.CLIOpenSSLFlags != capabilityCLIFlagsUnsupported {
			t.Fatalf("observation = %+v, want no native API and unsupported CLI flags", observation)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.ChainMechanism != ChainMechanismNone {
			t.Fatalf("chain mechanism = %q, want none", report.ChainMechanism)
		}
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			got := report.Availability[profile]
			if got.State != ProfileAvailabilityUnavailable || got.Reason != CapabilityReasonChainMechanismMissing {
				t.Fatalf("%s availability = %+v, want unavailable naming %s", profile, got, CapabilityReasonChainMechanismMissing)
			}
		}
	})
	t.Run("missing CLI and no native API leave no chain route", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{python: true})
		prefix := "import ssl as _ssl\nif hasattr(_ssl.SSLSocket, \"get_unverified_chain\"):\n    delattr(_ssl.SSLSocket, \"get_unverified_chain\")\n"
		observation := capabilityObservationFromScript(t, capabilityPythonSource(prefix, ""), env)
		if observation.CLIOpenSSLAvailable || observation.CLIOpenSSLFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli observation = %+v, want unavailable CLI with unknown flags", observation)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.ChainMechanism != ChainMechanismNone ||
			report.Availability[EngineProfileLegacy].Reason != CapabilityReasonChainMechanismMissing {
			t.Fatalf("report = %+v, want no chain route and the missing evidence named", report)
		}
	})
	t.Run("native API present does not require the CLI", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{python: true})
		prefix := "import ssl as _ssl\n_ssl.SSLSocket.get_unverified_chain = lambda self: []\n"
		observation := capabilityObservationFromScript(t, capabilityPythonSource(prefix, ""), env)
		if !observation.NativeChainAPI || observation.CLIOpenSSLAvailable {
			t.Fatalf("observation = %+v, want native chain API without a CLI", observation)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.ChainMechanism != ChainMechanismNativeAPI ||
			report.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
			t.Fatalf("report = %+v, want legacy measurable through the native API", report)
		}
	})
}

func TestCapabilityProducerEffectiveOfferCheckIsSharedWithMeasurement(t *testing.T) {
	if !strings.Contains(deploymentProbeSource, pythonTLSOfferCheckSource) {
		t.Fatal("measurement helper source does not derive from the shared in-memory offer check")
	}
	if !strings.Contains(deploymentCapabilityPythonSource, pythonTLSOfferCheckSource) {
		t.Fatal("capability source does not derive from the shared in-memory offer check")
	}
	env := capabilityStubEnv(t, capabilityToolEnv{python: true, cli: true, cliVersion: "3.5.0", cliFlags: true})
	prefix := "import ssl as _ssl\n_ssl.OPENSSL_VERSION_INFO = (3, 5, 0, 0, 0)\n_ssl.SSLSocket.get_unverified_chain = lambda self: []\n"
	overrides := map[string]struct {
		code string
		want string
	}{
		"effective offer present": {
			code: "\ndef hybrid_group_offer_state(host):\n    return \"offered\"\n",
			want: capabilityCLIGroupOffered,
		},
		"active policy drops the hybrid group": {
			code: "\ndef hybrid_group_offer_state(host):\n    return \"not_offered\"\n",
			want: capabilityCLIGroupNotOffered,
		},
	}
	for name, tc := range overrides {
		t.Run(name, func(t *testing.T) {
			observation := capabilityObservationFromScript(t, capabilityPythonSource(prefix, tc.code), env)
			if observation.OffersHybridGroup != tc.want {
				t.Fatalf("offers hybrid = %q, want %q", observation.OffersHybridGroup, tc.want)
			}
			report := capabilityReportFor(t, EngineProfileModernPQ, observation)
			got := report.Availability[EngineProfileModernPQ]
			if tc.want == capabilityCLIGroupOffered {
				if got.State != ProfileAvailabilityMeasurable || report.ConfiguredState != ProfileAvailabilityMeasurable {
					t.Fatalf("modern_pq = %+v configured=%s, want measurable", got, report.ConfiguredState)
				}
				return
			}
			if got.State != ProfileAvailabilityUnavailable || got.Reason != CapabilityReasonHybridOfferMissing {
				t.Fatalf("modern_pq = %+v, want unavailable with %s", got, CapabilityReasonHybridOfferMissing)
			}
			if legacy := report.Availability[EngineProfileLegacy]; legacy.State != ProfileAvailabilityMeasurable {
				t.Fatalf("legacy = %+v, want measurable beside the missing hybrid offer", legacy)
			}
		})
	}
}

func TestCapabilityProducerModernClientGroupAcceptance(t *testing.T) {
	env := capabilityStubEnv(t, capabilityToolEnv{
		python: true, cli: true, cliVersion: "3.5.10", cliFlags: true,
		cliGroups: "secp256r1:x25519:X25519MLKEM768:SecP256r1MLKEM768",
	})
	observation := capabilityObservationFromScript(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), env)
	if observation.NativeChainAPI || observation.OffersHybridGroup != capabilityCLIGroupNotOffered {
		t.Fatalf("python stack = %+v, want the Python 3.12 in-memory hybrid offer to stay definitively not_offered", observation)
	}
	if observation.CLIOpenSSLVersion != "3.5.10" ||
		observation.CLILegacyGroup != capabilityCLIGroupOffered ||
		observation.CLIModernPQGroup != capabilityCLIGroupOffered {
		t.Fatalf("cli observation = %+v, want the client's own modern group acceptance observed", observation)
	}
	report := capabilityReportFor(t, EngineProfileModernPQ, observation)
	if report.ChainMechanism != ChainMechanismOpenSSLClient ||
		report.ConfiguredState != ProfileAvailabilityMeasurable ||
		report.Availability[EngineProfileModernPQ].State != ProfileAvailabilityMeasurable ||
		report.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
		t.Fatalf("report = %+v, want both profiles measurable through the deciding openssl client", report)
	}
	if report.Python3 == nil || report.Python3.OffersHybridGroup != capabilityCLIGroupNotOffered {
		t.Fatalf("report python3 = %+v, want the effective offer to stay a diagnostic field", report.Python3)
	}
}

func TestCapabilityProducerCLIGroupStateUnknownAndFlagsUnknown(t *testing.T) {
	t.Run("group listing unavailable on a 3.5 client leaves both profiles unknown", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{
			python: true, cli: true, cliVersion: "3.5.0", cliFlags: true,
		})
		observation := capabilityObservationFromScript(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), env)
		if observation.CLILegacyGroup != capabilityCLIGroupUnknown ||
			observation.CLIModernPQGroup != capabilityCLIGroupUnknown {
			t.Fatalf("cli groups = legacy %q modern_pq %q, want both unknown when a 3.5 listing cannot be read",
				observation.CLILegacyGroup, observation.CLIModernPQGroup)
		}
		report := capabilityReportFor(t, EngineProfileModernPQ, observation)
		if report.ChainMechanism != ChainMechanismOpenSSLClient {
			t.Fatalf("chain mechanism = %q, want the deciding openssl client named", report.ChainMechanism)
		}
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			got := report.Availability[profile]
			if got.State != ProfileAvailabilityUnknown || got.Reason != CapabilityReasonGroupAcceptanceUnknown {
				t.Fatalf("%s availability = %+v, want unknown with %s", profile, got, CapabilityReasonGroupAcceptanceUnknown)
			}
		}
		if report.ConfiguredState != ProfileAvailabilityUnknown {
			t.Fatalf("configured modern_pq state = %q, want unknown rather than measurable", report.ConfiguredState)
		}
	})
	t.Run("unreadable client help leaves the chain mechanism unknown", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{
			python: true, cli: true, cliVersion: "3.5.0", cliFlags: true, cliFlagsUnknown: true,
		})
		observation := capabilityObservationFromScript(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), env)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli flags = %q, want unknown", observation.CLIOpenSSLFlags)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.ChainMechanism != ChainMechanismUnknown {
			t.Fatalf("chain mechanism = %q, want unknown", report.ChainMechanism)
		}
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			got := report.Availability[profile]
			if got.State != ProfileAvailabilityUnknown || got.Reason != CapabilityReasonChainMechanismUnknown {
				t.Fatalf("%s availability = %+v, want unknown with %s", profile, got, CapabilityReasonChainMechanismUnknown)
			}
		}
	})
	t.Run("missing -msg offer proof flag leaves no usable route", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{
			python: true, cli: true, cliVersion: "3.5.10", cliFlags: true,
			cliMissingFlag: "-msg", cliGroups: "x25519:X25519MLKEM768",
		})
		observation := capabilityObservationFromScript(t, capabilityPythonSource(ubuntu2404CapabilityPrefix, ""), env)
		if observation.CLIOpenSSLFlags != capabilityCLIFlagsUnsupported {
			t.Fatalf("cli flags = %q, want unsupported without the -msg offer proof flag", observation.CLIOpenSSLFlags)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.ChainMechanism != ChainMechanismNone {
			t.Fatalf("chain mechanism = %q, want none", report.ChainMechanism)
		}
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			got := report.Availability[profile]
			if got.State != ProfileAvailabilityUnavailable || got.Reason != CapabilityReasonChainMechanismMissing {
				t.Fatalf("%s availability = %+v, want unavailable with %s", profile, got, CapabilityReasonChainMechanismMissing)
			}
		}
	})
}

func TestCapabilityProducerNativeAPIUnchanged(t *testing.T) {
	nativePrefix := "import ssl as _ssl\n_ssl.OPENSSL_VERSION_INFO = (3, 5, 0, 0, 0)\n_ssl.SSLSocket.get_unverified_chain = lambda self: []\n"
	t.Run("native path ignores a stock CLI that cannot offer the hybrid group", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{
			python: true, cli: true, cliVersion: "3.0.13", cliFlags: true,
		})
		observation := capabilityObservationFromScript(t, capabilityPythonSource(nativePrefix,
			"\ndef hybrid_group_offer_state(host):\n    return \"offered\"\n"), env)
		report := capabilityReportFor(t, EngineProfileModernPQ, observation)
		if report.ChainMechanism != ChainMechanismNativeAPI ||
			report.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable ||
			report.Availability[EngineProfileModernPQ].State != ProfileAvailabilityMeasurable {
			t.Fatalf("report = %+v, want both profiles measurable through the native API unchanged", report)
		}
	})
	t.Run("native path depends on the effective Python offer not the CLI listing", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{
			python: true, cli: true, cliVersion: "3.5.10", cliFlags: true,
			cliGroups: "x25519:X25519MLKEM768",
		})
		observation := capabilityObservationFromScript(t, capabilityPythonSource(nativePrefix,
			"\ndef hybrid_group_offer_state(host):\n    return \"not_offered\"\n"), env)
		report := capabilityReportFor(t, EngineProfileModernPQ, observation)
		if report.ChainMechanism != ChainMechanismNativeAPI {
			t.Fatalf("chain mechanism = %q, want native_api", report.ChainMechanism)
		}
		if got := report.Availability[EngineProfileModernPQ]; got.State != ProfileAvailabilityUnavailable ||
			got.Reason != CapabilityReasonHybridOfferMissing {
			t.Fatalf("modern_pq availability = %+v, want unavailable with %s", got, CapabilityReasonHybridOfferMissing)
		}
	})
}

func TestCapabilityProducerEffectiveOfferVersusClientArgumentMismatch(t *testing.T) {
	t.Run("Python hybrid offer without a client group leaves modern_pq unavailable", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{
			python: true, cli: true, cliVersion: "3.0.13", cliFlags: true,
		})
		observation := capabilityObservationFromScript(t, capabilityPythonSource(ubuntu2404CapabilityPrefix,
			"\ndef hybrid_group_offer_state(host):\n    return \"offered\"\n"), env)
		if observation.OffersHybridGroup != capabilityCLIGroupOffered || observation.CLIModernPQGroup != capabilityCLIGroupNotOffered {
			t.Fatalf("observation = %+v, want the Python offer true and the deciding client group not offered", observation)
		}
		report := capabilityReportFor(t, EngineProfileModernPQ, observation)
		if got := report.Availability[EngineProfileModernPQ]; got.State != ProfileAvailabilityUnavailable ||
			got.Reason != CapabilityReasonHybridOfferMissing {
			t.Fatalf("modern_pq availability = %+v, want unavailable with %s", got, CapabilityReasonHybridOfferMissing)
		}
		if report.Python3.OffersHybridGroup != capabilityCLIGroupOffered {
			t.Fatalf("report python3 = %+v, want the diagnostic effective offer preserved", report.Python3)
		}
	})
	t.Run("client modern group without the Python offer still makes modern_pq measurable", func(t *testing.T) {
		env := capabilityStubEnv(t, capabilityToolEnv{
			python: true, cli: true, cliVersion: "3.5.10", cliFlags: true,
			cliGroups: "x25519:X25519MLKEM768",
		})
		observation := capabilityObservationFromScript(t, capabilityPythonSource(ubuntu2404CapabilityPrefix,
			"\ndef hybrid_group_offer_state(host):\n    return \"not_offered\"\n"), env)
		if observation.OffersHybridGroup != capabilityCLIGroupNotOffered || observation.CLIModernPQGroup != capabilityCLIGroupOffered {
			t.Fatalf("observation = %+v, want the Python offer false and the deciding client group offered", observation)
		}
		report := capabilityReportFor(t, EngineProfileModernPQ, observation)
		if report.Availability[EngineProfileModernPQ].State != ProfileAvailabilityMeasurable ||
			report.ConfiguredState != ProfileAvailabilityMeasurable {
			t.Fatalf("report = %+v, want modern_pq measurable through the deciding openssl client exchange", report)
		}
	})
}

// measurementHelperDecidingFlags extracts the fixed s_client argument tokens
// from the measurement helper's own deciding-exchange argv literal. The
// capability producer's required flag list is the single definition of the
// deciding exchange's fixed flags, so this parse is how the shipped helper is
// held to it.
func measurementHelperDecidingFlags(t *testing.T) []string {
	t.Helper()
	marker := `argv = [executable, "s_client"`
	start := strings.Index(deploymentProbeSource, marker)
	if start < 0 {
		t.Fatal("measurement helper source has no deciding openssl s_client argv")
	}
	end := strings.Index(deploymentProbeSource[start:], "]")
	if end < 0 {
		t.Fatal("measurement helper deciding argv is not terminated")
	}
	body := deploymentProbeSource[start : start+end]
	var flags []string
	for _, part := range strings.Split(body, `"`)[1:] {
		if strings.HasPrefix(part, "-") {
			flags = append(flags, part)
		}
	}
	if len(flags) == 0 {
		t.Fatal("measurement helper deciding argv declares no fixed flags")
	}
	return flags
}

func TestCapabilityProfileGroupArgsMatchMeasurementHelper(t *testing.T) {
	if !strings.Contains(deploymentProbeSource, pythonTLSOfferCheckSource) {
		t.Fatal("measurement helper source does not derive from the shared in-memory offer check")
	}
	if !strings.Contains(deploymentProbeSource, `"s_client", "-msg"`) {
		t.Fatal("measurement helper deciding exchange does not pin the -msg offer proof flag")
	}
	helperFlags := measurementHelperDecidingFlags(t)
	declared := make(map[string]struct{}, len(capabilityRequiredSClientFlags))
	for _, flag := range capabilityRequiredSClientFlags {
		declared[flag] = struct{}{}
	}
	observed := make(map[string]struct{}, len(helperFlags))
	for _, flag := range helperFlags {
		observed[flag] = struct{}{}
	}
	if len(declared) != len(observed) {
		t.Fatalf("deciding exchange flags = %v, capability required flags = %v, want the same set", helperFlags, capabilityRequiredSClientFlags)
	}
	for flag := range observed {
		if _, ok := declared[flag]; !ok {
			t.Fatalf("deciding exchange flag %q is not in the capability required flag list %v", flag, capabilityRequiredSClientFlags)
		}
	}
	for _, offer := range capabilityProfileGroupOffers {
		joined := strings.Join(offer.tokens, ":")
		prefix := `"` + offer.profile + `": {"groups": [`
		matched := false
		for _, line := range strings.Split(deploymentProbeSource, "\n") {
			if strings.Contains(line, prefix) {
				if !strings.Contains(line, `"argv": "`+joined+`"`) {
					t.Fatalf("measurement helper %s offer line %q does not carry the capability group argument %q", offer.profile, line, joined)
				}
				matched = true
			}
		}
		if !matched {
			t.Fatalf("measurement helper does not declare the %s profile offer", offer.profile)
		}
	}
}

func validCapabilityReply() map[string]any {
	return map[string]any{
		"status":                      "observed",
		"python_probe":                "ok",
		"python3_version":             "3.12.3",
		"python_openssl_version":      "3.0.13",
		"native_chain_api":            false,
		"native_tls13_x25519":         "offered",
		"offers_hybrid_group":         "not_offered",
		"openssl_cli_available":       true,
		"openssl_cli_version":         "3.0.13",
		"openssl_cli_flags":           "supported",
		"openssl_cli_legacy_group":    "offered",
		"openssl_cli_modern_pq_group": "not_offered",
		"host_available":              true,
		"dig_available":               false,
	}
}

func encodeCapabilityReply(t *testing.T, reply map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Fatalf("marshal capability reply: %v", err)
	}
	return string(encoded)
}

func TestCapabilityReplyStrictValidationAndNormalizedReasons(t *testing.T) {
	exact := encodeCapabilityReply(t, validCapabilityReply())
	rawJSON := func(mutate func(map[string]any)) string {
		reply := validCapabilityReply()
		mutate(reply)
		return encodeCapabilityReply(t, reply)
	}
	cases := []struct {
		name            string
		raw             string
		code            int
		execErr         error
		ctxTimeout      bool
		ctxCancel       bool
		ctxCancelInExec bool
		wantReason      string
	}{
		{name: "malformed json", raw: `{"status":`, wantReason: CapabilityReasonInvalidReply},
		{name: "invalid json start", raw: `not-json`, wantReason: CapabilityReasonInvalidReply},
		{name: "array instead of object", raw: `[]`, wantReason: CapabilityReasonInvalidReply},
		{name: "scalar instead of object", raw: `1`, wantReason: CapabilityReasonInvalidReply},
		{name: "empty output", raw: "", wantReason: CapabilityReasonInvalidReply},
		{name: "nonzero exit", raw: exact, code: 2, wantReason: CapabilityReasonInvalidReply},
		{name: "oversized output", raw: exact + strings.Repeat(" ", maxHostCapabilityOutputBytes), wantReason: CapabilityReasonInvalidReply},
		{name: "trailing data", raw: exact + `{}`, wantReason: CapabilityReasonInvalidReply},
		{name: "unknown member", raw: rawJSON(func(m map[string]any) { m["extra"] = true }), wantReason: CapabilityReasonInvalidReply},
		{name: "duplicate member", raw: strings.Replace(exact, `"status":"observed"`, `"status":"observed","status":"observed"`, 1), wantReason: CapabilityReasonInvalidReply},
		{name: "case alias member", raw: strings.Replace(exact, `"status"`, `"Status"`, 1), wantReason: CapabilityReasonInvalidReply},
		{name: "null value", raw: rawJSON(func(m map[string]any) { m["host_available"] = nil }), wantReason: CapabilityReasonInvalidReply},
		{name: "nested value", raw: rawJSON(func(m map[string]any) { m["host_available"] = map[string]any{"nested": true} }), wantReason: CapabilityReasonInvalidReply},
		{name: "missing member", raw: rawJSON(func(m map[string]any) { delete(m, "dig_available") }), wantReason: CapabilityReasonInvalidReply},
		{name: "wrong member type", raw: rawJSON(func(m map[string]any) { m["host_available"] = "yes" }), wantReason: CapabilityReasonInvalidReply},
		{name: "python facts without python", raw: rawJSON(func(m map[string]any) {
			m["python_probe"] = "missing"
		}), wantReason: CapabilityReasonInvalidReply},
		{name: "python ok without version", raw: rawJSON(func(m map[string]any) {
			m["python3_version"] = ""
		}), wantReason: CapabilityReasonInvalidReply},
		{name: "unknown python probe", raw: rawJSON(func(m map[string]any) { m["python_probe"] = "maybe" }), wantReason: CapabilityReasonInvalidReply},
		{name: "cli facts without cli", raw: rawJSON(func(m map[string]any) {
			m["openssl_cli_available"] = false
		}), wantReason: CapabilityReasonInvalidReply},
		{name: "cli flags without cli", raw: rawJSON(func(m map[string]any) {
			m["openssl_cli_available"] = false
			m["openssl_cli_version"] = ""
		}), wantReason: CapabilityReasonInvalidReply},
		{name: "unknown cli flags value", raw: rawJSON(func(m map[string]any) { m["openssl_cli_flags"] = "maybe" }), wantReason: CapabilityReasonInvalidReply},
		{name: "unknown cli group state", raw: rawJSON(func(m map[string]any) { m["openssl_cli_legacy_group"] = "maybe" }), wantReason: CapabilityReasonInvalidReply},
		{name: "missing cli group member", raw: rawJSON(func(m map[string]any) { delete(m, "openssl_cli_modern_pq_group") }), wantReason: CapabilityReasonInvalidReply},
		{name: "cli group facts without cli", raw: rawJSON(func(m map[string]any) {
			m["openssl_cli_available"] = false
			m["openssl_cli_version"] = ""
			m["openssl_cli_flags"] = "unknown"
		}), wantReason: CapabilityReasonInvalidReply},
		{name: "transport error", raw: "", execErr: errors.New("PRIVATE_MARKER transport loss"), wantReason: CapabilityReasonTransportLost},
		{name: "context deadline exceeded", ctxTimeout: true, wantReason: CapabilityReasonObservationTimeout},
		{name: "context canceled", ctxCancel: true, wantReason: CapabilityReasonObservationCanceled},
		{name: "context canceled while observing", raw: exact, ctxCancelInExec: true, wantReason: CapabilityReasonObservationCanceled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			executed := false
			var cancelDuringExec context.CancelFunc
			probe := NewSSHDeploymentProbe(func(ctx context.Context, command, _ string) (string, string, int, error) {
				executed = true
				if command != HostCapabilityCommand {
					t.Fatalf("capability command = %q, want %q", command, HostCapabilityCommand)
				}
				if tc.ctxTimeout {
					<-ctx.Done()
					return "", "", -1, ctx.Err()
				}
				if tc.ctxCancelInExec {
					cancelDuringExec()
				}
				return tc.raw, "", tc.code, tc.execErr
			})
			ctx := t.Context()
			switch {
			case tc.ctxTimeout:
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 20*time.Millisecond)
				defer cancel()
			case tc.ctxCancel:
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case tc.ctxCancelInExec:
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				cancelDuringExec = cancel
			}
			observation, err := probe.ObserveCapabilities(ctx)
			if err == nil {
				t.Fatalf("ObserveCapabilities = %+v, want unknown observation (%s)", observation, tc.wantReason)
			}
			if tc.ctxCancel && executed {
				t.Fatal("a canceled context must not execute the capability command")
			}
			report := buildHostCapabilityReport(EngineProfileModernPQ, observation, err, time.Now().UTC())
			if report.Status != HostCapabilityStatusUnknown || report.Reason != tc.wantReason {
				t.Fatalf("report status=%q reason=%q, want unknown with %q", report.Status, report.Reason, tc.wantReason)
			}
			if report.ConfiguredProfile != EngineProfileModernPQ ||
				report.ConfiguredState != ProfileAvailabilityUnknown {
				t.Fatalf("configured = %s/%s, want modern_pq/unknown", report.ConfiguredProfile, report.ConfiguredState)
			}
			if report.Python3 != nil || report.CLIOpenSSL != nil || report.ChainMechanism != "" {
				t.Fatalf("unknown report carries observed facts: %+v", report)
			}
			for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
				got := report.Availability[profile]
				if got.State != ProfileAvailabilityUnknown || got.Reason != tc.wantReason {
					t.Fatalf("%s availability = %+v, want unknown with %q", profile, got, tc.wantReason)
				}
			}
			if report.TerminalNegative == nil || report.TerminalNegative.State != TerminalNegativeUnknown ||
				report.TerminalNegative.Reason != tc.wantReason {
				t.Fatalf("terminal-negative = %+v, want unknown with %q", report.TerminalNegative, tc.wantReason)
			}
			encoded, marshalErr := json.Marshal(report)
			if marshalErr != nil {
				t.Fatalf("marshal report: %v", marshalErr)
			}
			for _, marker := range []string{"PRIVATE_MARKER", "OpenSSL 3.0.13 1 Jan"} {
				if strings.Contains(string(encoded), marker) {
					t.Fatalf("report leaked raw remote detail %q: %s", marker, encoded)
				}
			}
		})
	}
	t.Run("unusual CLI version text is dropped rather than surfaced", func(t *testing.T) {
		reply := validCapabilityReply()
		reply["openssl_cli_version"] = "3.0.13;PRIVATE_MARKER"
		raw := encodeCapabilityReply(t, reply)
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return raw, "", 0, nil
		})
		observation, err := probe.ObserveCapabilities(t.Context())
		if err != nil {
			t.Fatalf("ObserveCapabilities: %v", err)
		}
		if observation.CLIOpenSSLVersion != "" {
			t.Fatalf("cli version = %q, want the unusable token normalized away", observation.CLIOpenSSLVersion)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		encoded, _ := json.Marshal(report)
		if strings.Contains(string(encoded), "PRIVATE_MARKER") {
			t.Fatalf("report leaked raw CLI version text: %s", encoded)
		}
	})
	t.Run("nil probe and missing exec path are unknown transport loss", func(t *testing.T) {
		for name, probe := range map[string]*SSHDeploymentProbe{
			"nil probe":   nil,
			"no exec set": NewSSHDeploymentProbe(nil),
		} {
			if _, err := probe.ObserveCapabilities(t.Context()); err == nil ||
				capabilityFailureReason(err) != CapabilityReasonTransportLost ||
				!strings.Contains(err.Error(), CapabilityReasonTransportLost) {
				t.Fatalf("%s error = %v, want %s", name, err, CapabilityReasonTransportLost)
			}
		}
	})
	t.Run("unavailable CLI with unknown flags is a valid observation", func(t *testing.T) {
		reply := validCapabilityReply()
		reply["openssl_cli_available"] = false
		reply["openssl_cli_version"] = ""
		reply["openssl_cli_flags"] = "unknown"
		reply["openssl_cli_legacy_group"] = "unknown"
		reply["openssl_cli_modern_pq_group"] = "unknown"
		observation, err := parseCapabilityReply([]byte(encodeCapabilityReply(t, reply)))
		if err != nil {
			t.Fatalf("parse reply: %v", err)
		}
		report := capabilityReportFor(t, EngineProfileLegacy, observation)
		if report.CLIOpenSSL == nil || report.CLIOpenSSL.Available || report.CLIOpenSSL.SClientFlags != capabilityCLIFlagsUnknown {
			t.Fatalf("cli report = %+v, want unavailable with unknown flags", report.CLIOpenSSL)
		}
		if report.Availability[EngineProfileLegacy].Reason != CapabilityReasonChainMechanismMissing {
			t.Fatalf("legacy availability = %+v, want the missing chain route named", report.Availability[EngineProfileLegacy])
		}
	})
}

func TestCapabilityTerminalNegativeUnavailableIsNotGlobalProfileFailure(t *testing.T) {
	reply := validCapabilityReply()
	reply["host_available"] = false
	reply["dig_available"] = false
	observation, err := parseCapabilityReply([]byte(encodeCapabilityReply(t, reply)))
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}
	report := capabilityReportFor(t, EngineProfileLegacy, observation)
	terminal := report.TerminalNegative
	if terminal == nil || terminal.State != TerminalNegativeUnavailable ||
		terminal.Reason != CapabilityReasonDNSUtilityMissing ||
		terminal.HostAvailable || terminal.DigAvailable || terminal.Tool != "" {
		t.Fatalf("terminal-negative = %+v, want unavailable with %s and no tool", terminal, CapabilityReasonDNSUtilityMissing)
	}
	if report.Availability[EngineProfileLegacy].State != ProfileAvailabilityMeasurable {
		t.Fatalf("legacy availability = %+v, want measurable despite missing DNS tools", report.Availability[EngineProfileLegacy])
	}
}

func TestCapabilityEvidenceLimitsMatchAcceptedProducer(t *testing.T) {
	// The envelope budgets are the accepted producer's profile handshake
	// budgets: 8 KiB legacy and 17 KiB modern_pq.
	if legacyMaxChainBytes != 8*1024 || modernPQMaxChainBytes != 17*1024 {
		t.Fatalf("scanner chain budgets = legacy %d modern_pq %d, want 8192 and 17408",
			legacyMaxChainBytes, modernPQMaxChainBytes)
	}
	observation, err := parseCapabilityReply([]byte(encodeCapabilityReply(t, validCapabilityReply())))
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}
	observed := capabilityReportFor(t, EngineProfileLegacy, observation)
	unknown := buildHostCapabilityReport(EngineProfileModernPQ, HostCapabilityObservation{},
		capabilityFailure{reason: CapabilityReasonObservationTimeout}, time.Now().UTC())
	for name, report := range map[string]HostCapabilityReport{"observed": observed, "unknown": unknown} {
		limits := report.EvidenceLimits
		if limits == nil {
			t.Fatalf("%s report carries no evidence_limits", name)
		}
		if limits.ClientCertificateRequest != EvidenceLimitClientCertUnavailableBelow313 ||
			limits.TruncatedCollectorOutput != EvidenceLimitTruncatedCollectorInconclusive ||
			limits.RequiredChainSize != EvidenceLimitRequiredChainSizeMeasured {
			t.Fatalf("%s evidence limits = %+v, want the accepted fail-closed tokens", name, limits)
		}
		if limits.ChainBudgetBytes[EngineProfileLegacy] != legacyMaxChainBytes ||
			limits.ChainBudgetBytes[EngineProfileModernPQ] != modernPQMaxChainBytes ||
			len(limits.ChainBudgetBytes) != 2 {
			t.Fatalf("%s chain budgets = %v, want legacy %d and modern_pq %d only",
				name, limits.ChainBudgetBytes, legacyMaxChainBytes, modernPQMaxChainBytes)
		}
	}
}

func TestCapabilityReportWireShape(t *testing.T) {
	reply := validCapabilityReply()
	observation, err := parseCapabilityReply([]byte(encodeCapabilityReply(t, reply)))
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}
	report := capabilityReportFor(t, EngineProfileLegacy, observation)
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatalf("unmarshal wire: %v", err)
	}
	for _, key := range []string{
		"status", "observed_at", "configured_profile", "configured_state",
		"python3", "openssl_cli", "chain_mechanism", "terminal_negative_confirmation", "availability",
		"evidence_limits",
	} {
		if _, present := wire[key]; !present {
			t.Fatalf("capability report missing %q: %s", key, encoded)
		}
	}
	var availability map[string]map[string]string
	if err := json.Unmarshal(wire["availability"], &availability); err != nil {
		t.Fatalf("unmarshal availability: %v", err)
	}
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		if _, present := availability[profile]; !present {
			t.Fatalf("availability missing %q: %s", profile, encoded)
		}
	}
	if availability[EngineProfileModernPQ]["state"] != ProfileAvailabilityUnavailable ||
		availability[EngineProfileModernPQ]["reason"] != CapabilityReasonHybridOfferMissing {
		t.Fatalf("modern_pq wire availability = %v", availability[EngineProfileModernPQ])
	}
}

func TestCapabilityProbeFillsBoundAndFreshnessFields(t *testing.T) {
	// capabilityObservationBound caps an oversized configured timeout and
	// keeps a smaller one.
	if got := capabilityObservationBound(30 * time.Second); got != hostCapabilityObservationMaxTimeout {
		t.Fatalf("bound(30s) = %s, want the observation cap %s", got, hostCapabilityObservationMaxTimeout)
	}
	if got := capabilityObservationBound(40 * time.Millisecond); got != 40*time.Millisecond {
		t.Fatalf("bound(40ms) = %s, want the configured bound", got)
	}
	if got := capabilityObservationBound(0); got != hostCapabilityObservationMaxTimeout {
		t.Fatalf("bound(0) = %s, want the observation cap", got)
	}
	report := capabilityReportFor(t, EngineProfileLegacy, HostCapabilityObservation{PythonProbe: capabilityPythonProbeMissing})
	if report.ObservedAt.IsZero() {
		t.Fatal("observed report has zero observed_at")
	}
	if !strings.Contains(fmt.Sprint(report.ConfiguredProfile), EngineProfileLegacy) {
		t.Fatalf("configured profile = %q", report.ConfiguredProfile)
	}
}
