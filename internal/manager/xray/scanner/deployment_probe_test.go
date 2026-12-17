package scanner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// runDeploymentScript runs the shipped helper source directly with a local
// python3 process. Controlled fixtures use only localhost or a loopback TLS
// listener; no external host is resolved or contacted.
func runDeploymentScript(t *testing.T, args []string, env []string, dir string) (string, int) {
	t.Helper()
	return runDeploymentScriptSource(t, deploymentProbeSource, args, env, dir)
}

func runDeploymentScriptSource(t *testing.T, source string, args []string, env []string, dir string) (string, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "python3", append([]string{"-"}, args...)...)
	cmd.Stdin = strings.NewReader(source)
	cmd.Env = append(os.Environ(), env...)
	if dir != "" {
		cmd.Dir = dir
	}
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
	t.Fatalf("run deployment script: %v (%s)", err, stderr.String())
	return "", -1
}

func localScriptExec(host, port, domain, caFile string) DeploymentExecFunc {
	return func(ctx context.Context, command, script string) (string, string, int, error) {
		args := []string{"-"}
		if fields := strings.Fields(command); len(fields) > 4 {
			// python3 - measure <domain> <address> <port> <profile> <timeout>
			for _, field := range fields[2:] {
				args = append(args, strings.Trim(field, "'"))
			}
			args[3] = host
			args[4] = port
		} else {
			args = append(args, "measure", domain, host, port, "legacy", "2000")
		}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+caFile)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err == nil {
			return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), 0, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), exitErr.ExitCode(), nil
		}
		return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), -1, err
	}
}

func scriptProbeForListener(t *testing.T, listenerAddr, domain, caFile string) *SSHDeploymentProbe {
	t.Helper()
	host, port, err := net.SplitHostPort(listenerAddr)
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	return NewSSHDeploymentProbe(localScriptExec(host, port, domain, caFile))
}

func startScriptPeer(t *testing.T, domain string, configure func(*tls.Config)) (*httptest.Server, string) {
	t.Helper()
	certificate, _, caFile := generateTestCertificateCAFile(t, domain)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	config := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	if configure != nil {
		configure(config)
	}
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, caFile
}

func TestDeploymentProbeScriptMeasuresNativeDurations(t *testing.T) {
	domain := scanFixtureDomain
	peer, caFile := startScriptPeer(t, domain, nil)
	probe := scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile)
	before := time.Now().UTC().Add(-2 * time.Second)
	measurement, err := probe.Measure(t.Context(), domain, scanFixtureAddress, 2*time.Second, EngineProfileLegacy)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if measurement.Status != "ok" || measurement.Address != scanFixtureAddress.String() || measurement.Family != "ipv4" ||
		measurement.Origin != OriginDeploymentHost {
		t.Fatalf("measurement = %+v, want an ok server-side IPv4 observation", measurement)
	}
	if measurement.MeasuredAt.Before(before) || measurement.MeasuredAt.After(time.Now().UTC().Add(2*time.Second)) {
		t.Fatalf("measured_at = %v, want the deployment host observation time", measurement.MeasuredAt)
	}
	if measurement.ConnectMS == nil || measurement.TLSMS == nil {
		t.Fatalf("native durations = connect %v tls %v, want both observed", measurement.ConnectMS, measurement.TLSMS)
	}
	if !measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.X25519 || measurement.Curve != "X25519" ||
		measurement.ALPN != "h2" || !measurement.ALPNH2 || !measurement.CertValid || measurement.Attempts != 1 {
		t.Fatalf("TLS observations = %+v", measurement)
	}
	if measurement.CertChainBytes == nil || *measurement.CertChainBytes <= 0 {
		t.Fatalf("certificate chain length = %v, want the presented chain's DER length", measurement.CertChainBytes)
	}
	if measurement.CertFailureKind != "" || measurement.PQCapable != nil {
		t.Fatalf("successful observation carries failure or PQ evidence: %+v", measurement)
	}
	fields, err := json.Marshal(measurement)
	if err != nil {
		t.Fatalf("marshal measurement: %v", err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(fields, &wire); err != nil {
		t.Fatalf("unmarshal measurement: %v", err)
	}
	for _, key := range []string{"address", "family", "origin", "measured_at", "status", "connect_ms", "tls_ms"} {
		if _, present := wire[key]; !present {
			t.Fatalf("wire observation missing %q: %s", key, fields)
		}
	}
	if strings.Contains(string(fields), `"error"`) || strings.Contains(string(fields), `"stderr"`) {
		t.Fatalf("observation leaked raw helper output: %s", fields)
	}
}

// A P-256-only peer rejects the X25519-only offer. One bounded
// prime256v1-restricted attribution handshake then proves the peer's only
// accepted group, which is a conclusive protocol incompatibility: no
// unattributed claim ("without X25519 support" from an alert alone) is made.
func TestDeploymentProbeScriptP256OnlyIsConclusive(t *testing.T) {
	domain := scanFixtureDomain
	peer, caFile := startScriptPeer(t, domain, func(config *tls.Config) {
		config.CurvePreferences = []tls.CurveID{tls.CurveP256}
	})
	probe := scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile)
	measurement, err := probe.Measure(t.Context(), domain, scanFixtureAddress, 4*time.Second, EngineProfileLegacy)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if measurement.Status != "tls_failed" || !measurement.NegotiationMeasured || !measurement.TLS13 ||
		measurement.X25519 || measurement.Curve != "P-256" || measurement.ALPN != "h2" || !measurement.ALPNH2 ||
		measurement.CurveInconclusive || measurement.Failure != "curve_incompatible" || measurement.Attempts != 3 {
		t.Fatalf("P-256-only measurement = %+v, want a conclusive P-256 attribution after three attempts", measurement)
	}
	if !strings.Contains(measurement.Reason, "without X25519 support") {
		t.Fatalf("reason = %q, want the attributed P-256 mismatch", measurement.Reason)
	}
	if measurement.ConnectMS == nil || measurement.TLSMS == nil {
		t.Fatalf("completed negotiation durations = connect %v tls %v", measurement.ConnectMS, measurement.TLSMS)
	}
	if measurement.CertChainBytes == nil || *measurement.CertChainBytes <= 0 {
		t.Fatalf("attribution chain length = %v, want the negotiated chain", measurement.CertChainBytes)
	}
}

// A legacy-profile scan of a P-256-only peer is a conclusive rejection under
// the profile gate, and the same peer is refused under modern_pq: the gate
// offers only the groups the profile accepts.
func TestDeploymentProbeScriptP256OnlyIsConclusiveUnderBothProfiles(t *testing.T) {
	domain := scanFixtureDomain
	peer, caFile := startScriptPeer(t, domain, func(config *tls.Config) {
		config.CurvePreferences = []tls.CurveID{tls.CurveP256}
	})
	probe := scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile)
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		t.Run(profile, func(t *testing.T) {
			measurement, err := probe.Measure(t.Context(), domain, scanFixtureAddress, 5*time.Second, profile)
			if err != nil {
				t.Fatalf("Measure: %v", err)
			}
			if measurement.Failure != "curve_incompatible" || measurement.Status != "tls_failed" ||
				measurement.X25519 || measurement.CurveInconclusive || measurement.Curve != "P-256" {
				t.Fatalf("P-256-only measurement under %s = %+v, want a conclusive curve rejection", profile, measurement)
			}
		})
	}
}

func TestDeploymentProbeScriptEnforcesALPN(t *testing.T) {
	domain := scanFixtureDomain
	peer, caFile := startScriptPeer(t, domain, func(config *tls.Config) {
		config.NextProtos = []string{"http/1.1"}
	})
	probe := scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile)
	measurement, err := probe.Measure(t.Context(), domain, scanFixtureAddress, 2*time.Second, EngineProfileLegacy)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if measurement.Status != "tls_failed" || !measurement.NegotiationMeasured || !measurement.X25519 ||
		measurement.Curve != "X25519" || measurement.ALPN != "http/1.1" || measurement.ALPNH2 || measurement.CurveInconclusive ||
		measurement.Failure != "alpn_mismatch" {
		t.Fatalf("wrong-ALPN measurement = %+v", measurement)
	}
	if measurement.Reason != `negotiated ALPN "http/1.1" instead of h2` {
		t.Fatalf("reason = %q", measurement.Reason)
	}
}

func TestDeploymentProbeScriptRejectsUntrustedCertificate(t *testing.T) {
	domain := scanFixtureDomain
	peer, _ := startScriptPeer(t, domain, nil)
	_, _, otherCA := generateTestCertificateCAFile(t, "other.example.test")
	probe := scriptProbeForListener(t, peer.Listener.Addr().String(), domain, otherCA)
	measurement, err := probe.Measure(t.Context(), domain, scanFixtureAddress, 2*time.Second, EngineProfileLegacy)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if measurement.Status != "tls_failed" || measurement.NegotiationMeasured || measurement.TLSMS != nil ||
		measurement.ConnectMS == nil || measurement.CertValid || measurement.Attempts != 1 ||
		measurement.Failure != "cert_verification_failed" || measurement.CertFailureKind != certFailureUntrusted {
		t.Fatalf("untrusted certificate measurement = %+v", measurement)
	}
	if !strings.Contains(measurement.Reason, "certificate verification failed") {
		t.Fatalf("reason = %q, want certificate verification failure", measurement.Reason)
	}
}

// A certificate for another hostname is its own failure kind, carrying the
// same single certificate_failure class and the verifier's reason.
func TestDeploymentProbeScriptSplitsWrongHostnameCertificate(t *testing.T) {
	domain := scanFixtureDomain
	certificate, _, caFile := generateTestCertificateCAFile(t, "other.example.test")
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	probe := scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile)
	measurement, err := probe.Measure(t.Context(), domain, scanFixtureAddress, 2*time.Second, EngineProfileLegacy)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if measurement.Status != "tls_failed" || measurement.Failure != "cert_verification_failed" ||
		measurement.CertFailureKind != certFailureHostname || measurement.NegotiationMeasured {
		t.Fatalf("wrong-hostname measurement = %+v, want a hostname certificate failure", measurement)
	}
}

func TestDeploymentProbeScriptHandshakeTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	release := make(chan struct{})
	accepted := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		close(accepted)
		defer conn.Close()
		<-release
	}()
	t.Cleanup(func() {
		close(release)
		_ = listener.Close()
	})
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	probe := NewSSHDeploymentProbe(localScriptExec(host, port, scanFixtureDomain, ""))
	start := time.Now()
	measurement, err := probe.Measure(t.Context(), scanFixtureDomain, scanFixtureAddress, 150*time.Millisecond, EngineProfileLegacy)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout measurement took %s", elapsed)
	}
	select {
	case <-accepted:
	default:
		t.Fatal("helper never connected to the controlled listener")
	}
	if measurement.Status != "tls_failed" || measurement.NegotiationMeasured || measurement.TLSMS != nil ||
		measurement.ConnectMS == nil || measurement.Attempts != 1 {
		t.Fatalf("timeout measurement = %+v, want bounded unavailable TLS duration", measurement)
	}
	if measurement.Reason != "tls handshake timed out" {
		t.Fatalf("timeout reason = %q, want tls handshake timed out", measurement.Reason)
	}
}

func TestDeploymentProbeResolveLocalhostAndCleanDirectory(t *testing.T) {
	work := t.TempDir()
	stdout, code := runDeploymentScript(t, []string{"resolve", "localhost", "5000"}, []string{"TMPDIR=" + work}, work)
	if code != 0 {
		t.Fatalf("resolve localhost exit = %d stdout=%s", code, stdout)
	}
	observation, err := parseResolveReply([]byte(strings.TrimSpace(stdout)))
	if err != nil {
		t.Fatalf("parse localhost resolve: %v", err)
	}
	foundLoopback := false
	for _, address := range observation.Addresses {
		if address == netip.MustParseAddr("127.0.0.1") {
			foundLoopback = true
		}
	}
	if !foundLoopback {
		t.Fatalf("localhost resolve = %+v, want 127.0.0.1", observation.Addresses)
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		t.Fatalf("read helper work dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("helper created temporary files: %v", entries)
	}
}

func TestDeploymentProbeRejectsHostnameAddress(t *testing.T) {
	stdout, code := runDeploymentScript(t, []string{"measure", scanFixtureDomain, "not-an-ip", "443", "legacy", "500"}, nil, "")
	if code != 2 || !strings.Contains(stdout, `"status":"invalid_request"`) {
		t.Fatalf("hostname address exit=%d stdout=%q, want invalid_request", code, stdout)
	}
}

func TestDeploymentProbeRejectsUnknownEngineProfile(t *testing.T) {
	stdout, code := runDeploymentScript(t, []string{"measure", scanFixtureDomain, "11.0.0.1", "443", "mystery_profile", "500"}, nil, "")
	if code != 2 || !strings.Contains(stdout, `"status":"invalid_request"`) {
		t.Fatalf("unknown profile exit=%d stdout=%q, want invalid_request", code, stdout)
	}
	probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
		t.Fatal("an unknown profile must not execute the helper")
		return "", "", 0, nil
	})
	if _, err := probe.Measure(context.Background(), scanFixtureDomain, scanFixtureAddress, time.Second, "mystery_profile"); !errors.Is(err, ErrDeploymentProbeUnavailable) {
		t.Fatalf("unknown profile measure error = %v, want unavailable", err)
	}
}

func TestDeploymentProbeParseReplies(t *testing.T) {
	t.Run("dns failed is candidate failure", func(t *testing.T) {
		_, err := parseResolveReply([]byte(`{"status":"dns_failed"}`))
		if !errors.Is(err, errCandidateDNS) {
			t.Fatalf("dns_failed error = %v, want candidate DNS failure", err)
		}
	})
	t.Run("resolver family unsupported", func(t *testing.T) {
		observation, err := parseResolveReply([]byte(`{"status":"ok","answers":[{"address":"11.0.0.1","family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"unsupported"}}`))
		if err != nil || len(observation.Addresses) != 1 || observation.IPv4Status != FamilyStatusAnswers ||
			observation.IPv6Status != FamilyStatusUnsupported || len(observation.UnsupportedFamilies()) != 1 ||
			observation.UnsupportedFamilies()[0] != "ipv6" {
			t.Fatalf("observation=%+v err=%v", observation, err)
		}
	})
	t.Run("measure family unsupported", func(t *testing.T) {
		reply := `{"status":"family_unsupported","family":"ipv6","measured_at":"2026-01-02T03:04:05.000Z","failure":"family_unsupported"}`
		measurement, err := parseMeasureReply([]byte(reply), netip.MustParseAddr("2600::9"))
		if err != nil || measurement.Status != "family_unsupported" || measurement.Origin != OriginDeploymentHost ||
			measurement.ConnectMS != nil || measurement.TLSMS != nil || measurement.Attempts != 0 ||
			measurement.Reason != "IPv6 is not available on the deployment host" {
			t.Fatalf("measurement=%+v err=%v", measurement, err)
		}
	})
	t.Run("zero durations are observed", func(t *testing.T) {
		reply := `{"status":"ok","family":"ipv4","measured_at":"2026-01-02T03:04:05.000Z","attempts":1,"connect_ms":0,"tls_ms":0,"negotiation_measured":true,"tls13":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true,"cert_valid":true}`
		measurement, err := parseMeasureReply([]byte(reply), netip.MustParseAddr("11.0.0.1"))
		if err != nil || measurement.ConnectMS == nil || *measurement.ConnectMS != 0 || measurement.TLSMS == nil || *measurement.TLSMS != 0 {
			t.Fatalf("measurement=%+v err=%v", measurement, err)
		}
		wire, _ := json.Marshal(measurement)
		if !strings.Contains(string(wire), `"connect_ms":0`) || !strings.Contains(string(wire), `"tls_ms":0`) {
			t.Fatalf("zero durations missing from wire: %s", wire)
		}
	})
	t.Run("malformed replies are unavailable", func(t *testing.T) {
		address := netip.MustParseAddr("2600::9")
		for _, raw := range []string{
			`{"status":"ok","unknown":true}`,
			`{"status":"ok"} {"status":"ok"}`,
			`{"status":"tls_failed","family":"ipv4","measured_at":"bad","attempts":1}`,
			`{"status":"ok","family":"ipv4","measured_at":"2026-01-02T03:04:05Z","attempts":1,"connect_ms":1,"tls_ms":2,"negotiation_measured":true,"tls13":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true,"cert_valid":true,"failure":"alpn_mismatch"}`,
			`{"status":"ok","family":"ipv4","measured_at":"2026-01-02T03:04:05Z","attempts":1,"connect_ms":1,"tls_ms":2,"negotiation_measured":true,"tls13":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true,"cert_valid":true}`,
		} {
			if _, err := parseMeasureReply([]byte(raw), address); !errors.Is(err, ErrDeploymentProbeUnavailable) {
				t.Fatalf("malformed reply %s error = %v, want unavailable", raw, err)
			}
		}
	})
}

func TestDeploymentProbeExecutionFailuresAreUnavailable(t *testing.T) {
	cases := []struct {
		name string
		exec DeploymentExecFunc
	}{
		{"missing helper", func(context.Context, string, string) (string, string, int, error) {
			return "", "", 127, nil
		}},
		{"empty stdout", func(context.Context, string, string) (string, string, int, error) {
			return "", "", 0, nil
		}},
		{"oversized stdout", func(context.Context, string, string) (string, string, int, error) {
			return strings.Repeat("x", maxDeploymentOutputBytes+1), "", 0, nil
		}},
		{"exec error", func(context.Context, string, string) (string, string, int, error) {
			return "", "PRIVATE_MARKER", -1, errors.New("transport failed with PRIVATE_MARKER")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := NewSSHDeploymentProbe(tc.exec)
			_, err := probe.Resolve(context.Background(), scanFixtureDomain)
			if !errors.Is(err, ErrDeploymentProbeUnavailable) {
				t.Fatalf("Resolve error = %v, want unavailable", err)
			}
			if strings.Contains(err.Error(), "PRIVATE_MARKER") {
				t.Fatalf("unavailable error leaked remote detail: %v", err)
			}
		})
	}
	t.Run("provider refusal propagates", func(t *testing.T) {
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return "", "", -1, ssh.ErrProviderAbsent
		})
		_, err := probe.Resolve(context.Background(), scanFixtureDomain)
		if !errors.Is(err, ssh.ErrProviderAbsent) {
			t.Fatalf("Resolve error = %v, want provider absent", err)
		}
	})
	t.Run("command and script travel unchanged", func(t *testing.T) {
		var gotCommand, gotScript string
		probe := NewSSHDeploymentProbe(func(_ context.Context, command, script string) (string, string, int, error) {
			gotCommand, gotScript = command, script
			return `{"status":"ok","answers":[{"address":"11.0.0.1","family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"unsupported"}}`, "", 0, nil
		})
		if _, err := probe.Resolve(context.Background(), scanFixtureDomain); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if gotCommand != "python3 - resolve 'measured.example.test' '5000'" {
			t.Fatalf("command = %q", gotCommand)
		}
		if gotScript != deploymentProbeSource || !strings.Contains(gotScript, "def measure(") {
			t.Fatal("helper source did not reach the deployment host stdin")
		}
		for _, forbidden := range []string{"urllib", "os.system", "os.popen", "shell=True", "wget", "curl", "open("} {
			if strings.Contains(strings.ReplaceAll(gotScript, "Popen(", ""), forbidden) {
				t.Fatalf("helper source must stay read-only without downloads or a shell, found %q", forbidden)
			}
		}
		if !strings.Contains(gotScript, `shutil.which("openssl")`) || !strings.Contains(gotScript, `"s_client"`) {
			t.Fatal("helper source lost the Python < 3.13 presented-chain fallback client")
		}
	})
}

func TestDeploymentProbeMeasureRejectsInvalidAddress(t *testing.T) {
	probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
		t.Fatal("invalid address must not execute the helper")
		return "", "", 0, nil
	})
	if _, err := probe.Measure(context.Background(), scanFixtureDomain, netip.Addr{}, time.Second, EngineProfileLegacy); !errors.Is(err, ErrDeploymentProbeUnavailable) {
		t.Fatalf("measure invalid address error = %v, want unavailable", err)
	}
	zoned := netip.MustParseAddr("fe80::1%eth0")
	if _, err := probe.Measure(context.Background(), scanFixtureDomain, zoned, time.Second, EngineProfileLegacy); !errors.Is(err, ErrDeploymentProbeUnavailable) {
		t.Fatalf("measure zoned address error = %v, want unavailable", err)
	}
}

// scriptDeployment combines a controlled deployment resolver answer with the
// real helper-driven measurement against a loopback TLS peer.
type scriptDeployment struct {
	addresses []netip.Addr
	probe     *SSHDeploymentProbe
}

func (d *scriptDeployment) Resolve(context.Context, string) (ResolveObservation, error) {
	return answerObservation(d.addresses), nil
}

func (d *scriptDeployment) Measure(ctx context.Context, domain string, address netip.Addr, timeout time.Duration, profile string) (AddressMeasurement, error) {
	return d.probe.Measure(ctx, domain, address, timeout, profile)
}
