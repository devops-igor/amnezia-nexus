package xray

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func parseResolvedIPs(raw ...string) []net.IP {
	out := make([]net.IP, 0, len(raw))
	for _, entry := range raw {
		out = append(out, net.ParseIP(entry))
	}
	return out
}

// routedRevalidationEnv is a deployment-equivalent environment whose resolver
// returns resolved and whose tunnel dials route each resolved address to a
// controlled TLS endpoint, recording every dial address.
func routedRevalidationEnv(resolved []net.IP, routes map[string]string, rootCAs *x509.CertPool) (targetRevalidationEnv, func() []string) {
	var mu sync.Mutex
	var dialed []string
	env := targetRevalidationEnv{
		resolveHost: func(context.Context, string) ([]net.IP, error) { return resolved, nil },
		dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			target, ok := routes[host]
			if !ok {
				return nil, fmt.Errorf("controlled fixture has no route for %s", host)
			}
			return (&net.Dialer{}).DialContext(ctx, network, target)
		},
		rootCAs: rootCAs,
	}
	return env, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), dialed...)
	}
}

func nonLocalGeoDB(t *testing.T) *geodb.GeoDB {
	t.Helper()
	db := geodb.NewGeoDBFromRanges([]geodb.IPRange{
		{StartIP: 0xC0000209, EndIP: 0xC0000209, ASN: 64512, Country: [2]byte{'D', 'E'}}, // 192.0.2.9 candidate
		{StartIP: 0xC6336405, EndIP: 0xC6336405, ASN: 64513, Country: [2]byte{'U', 'S'}}, // 198.51.100.5 server
	})
	passed, _, _, _, _, reason := db.ValidateGeoProximity(net.ParseIP("198.51.100.5"), net.ParseIP("192.0.2.9"))
	if passed || !strings.Contains(reason, "non-CDN ASN") {
		t.Fatalf("fixture must be a genuine geo mismatch, got passed=%v reason=%q", passed, reason)
	}
	return db
}

func installTargetWithRevalidation(
	t *testing.T,
	serverID int64,
	serverHost, target string,
	evidence *models.VLESSTargetScanEvidence,
	env targetRevalidationEnv,
) (*mockXraySSHClient, []byte, *models.Server, error) {
	t.Helper()
	mockSSH := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "f1111111-2222-4333-8444-555555555555")
	mockSSH.files[XrayConfigPath] = append([]byte(nil), oldCfg...)
	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	mgr.SetTargetRevalidator(func(ctx context.Context, _ ssh.SSHClient, host string, scope RealityEndpointScope, ev *models.VLESSTargetScanEvidence) error {
		return revalidateSelectedTarget(ctx, host, scope, ev, env)
	})
	mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
		return 15, nil
	})
	server := &models.Server{
		ID:   serverID,
		Host: serverHost,
		Protocols: map[string]any{
			models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": "example.com"},
		},
	}
	err := mgr.Install(context.Background(), server, map[string]any{
		"port": 8443,
		"vless_options": &models.VLESSInstallOptions{
			Port:         "8443",
			ServerName:   target,
			Flow:         "xtls-rprx-vision",
			ScanEvidence: evidence,
		},
	})
	return mockSSH, oldCfg, server, err
}

func assertInstallUnmutated(t *testing.T, mockSSH *mockXraySSHClient, oldCfg []byte, server *models.Server) {
	t.Helper()
	if !bytes.Equal(mockSSH.files[XrayConfigPath], oldCfg) {
		t.Fatal("a refused revalidation must leave the previous configuration bytes intact (no upload)")
	}
	if n := mockSSH.uploadCount(); n != 0 {
		t.Fatalf("a refused revalidation must not upload a configuration; saw %d upload(s)", n)
	}
	for _, cmd := range mockSSH.commands {
		for _, forbidden := range []string{"docker run", "docker stop", "docker rename", "mkdir -p"} {
			if strings.Contains(cmd, forbidden) {
				t.Fatalf("a refused revalidation must not mutate the host; found %q in %q", forbidden, cmd)
			}
		}
	}
	protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
	if protoMeta["server_name"] != "example.com" {
		t.Fatalf("recorded server_name changed after refusal: %v", protoMeta["server_name"])
	}
}

// TestXrayInstall_RefusesChangedAAAAAndIncompatibleNonFirstAddress proves the
// preflight covers the runtime address families and every resolved endpoint:
// a changed AAAA or an incompatible non-first A is refused before any config
// upload, leaving the previous configuration untouched.
func TestXrayInstall_RefusesChangedAAAAAndIncompatibleNonFirstAddress(t *testing.T) {
	const target = "address-surface.example.net"
	const serverHost = "198.51.100.5"

	t.Run("changed AAAA is refused before config upload", func(t *testing.T) {
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		env, _ := routedRevalidationEnv(parseResolvedIPs("192.0.2.9", "2001:db8::20"), map[string]string{
			"192.0.2.9": good, "2001:db8::20": good,
		}, rootCAs)
		evidence := compatibleTargetEvidence(target, []string{"192.0.2.9", "2001:db8::19"})
		mockSSH, oldCfg, server, err := installTargetWithRevalidation(t, 960, serverHost, target, evidence, env)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a changed AAAA", err)
		}
		for _, want := range []string{"resolved address set changed since the scan", "2001:db8::19", "2001:db8::20"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
		}
		assertInstallUnmutated(t, mockSSH, oldCfg, server)
	})

	t.Run("incompatible non-first A is refused before config upload", func(t *testing.T) {
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		bad := startRevalidationTLSServer(t, cert, []string{"http/1.1"})
		env, dialed := routedRevalidationEnv(parseResolvedIPs("192.0.2.10", "192.0.2.9"), map[string]string{
			"192.0.2.9": good, "192.0.2.10": bad,
		}, rootCAs)
		evidence := compatibleTargetEvidence(target, []string{"192.0.2.9", "192.0.2.10"})
		mockSSH, oldCfg, server, err := installTargetWithRevalidation(t, 961, serverHost, target, evidence, env)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an incompatible endpoint", err)
		}
		for _, want := range []string{"TLS profile changed since the scan", "192.0.2.10"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443,192.0.2.10:443" {
			t.Fatalf("dialed = %q, want every resolved endpoint probed", got)
		}
		assertInstallUnmutated(t, mockSSH, oldCfg, server)
	})
}

// dnsReply is one scripted deployment-host DNS command answer.
type dnsReply struct {
	out  string
	code int
	err  error
}

// dnsAnsweringSSH answers the deployment-host resolver probe and per-family
// lookups through the real scanner command boundary, recording every DNS
// command issued, and delegates every other command to the install mock.
type dnsAnsweringSSH struct {
	*mockXraySSHClient
	mu      sync.Mutex
	dnsCmds []string
	replies map[string]dnsReply
}

func isDeploymentDNSCommand(cmd string) bool {
	return strings.HasPrefix(cmd, "command -v host") ||
		strings.HasPrefix(cmd, "LC_ALL=C host ") ||
		strings.HasPrefix(cmd, "LC_ALL=C dig ")
}

func (m *dnsAnsweringSSH) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if !isDeploymentDNSCommand(cmd) {
		return m.mockXraySSHClient.RunCommand(ctx, cmd)
	}
	m.mu.Lock()
	m.dnsCmds = append(m.dnsCmds, cmd)
	reply, ok := m.replies[cmd]
	m.mu.Unlock()
	if !ok {
		return "", "", 127, nil
	}
	return reply.out, "", reply.code, reply.err
}

func (m *dnsAnsweringSSH) issuedDNSCommands() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.dnsCmds...)
}

func deploymentDNSReplies(target, aAnswer string, aCode int, aaaaAnswer string, aaaaCode int) map[string]dnsReply {
	return map[string]dnsReply{
		"command -v host 2>/dev/null || command -v dig 2>/dev/null || echo none": {out: "/usr/bin/host\n"},
		"LC_ALL=C host -v -t A '" + target + "'":                                 {out: aAnswer, code: aCode},
		"LC_ALL=C host -v -t AAAA '" + target + "'":                              {out: aaaaAnswer, code: aaaaCode},
	}
}

// retainedRealityConfig renders a retained config whose REALITY inbound names
// an explicit destination, so a repair fixture can keep an SNI and a
// destination that differ (or a destination that is not dialable).
func retainedRealityConfig(t *testing.T, serverNames []string, dest string) []byte {
	t.Helper()
	return retainedRealityConfigWith(t, serverNames, dest, nil)
}

// retainedRealityConfigWith renders a retained REALITY config carrying extra
// realitySettings fields exactly as written, such as a modern target override.
func retainedRealityConfigWith(t *testing.T, serverNames []string, dest string, extra map[string]any) []byte {
	t.Helper()
	key, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	realitySettings := map[string]any{
		"show":        false,
		"dest":        dest,
		"xver":        0,
		"serverNames": serverNames,
		"privateKey":  key,
		"shortIds":    []any{"0123456789abcdef"},
	}
	for name, value := range extra {
		realitySettings[name] = value
	}
	doc := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{
			map[string]any{
				"port":     8443,
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    []any{map[string]any{"id": "e1111111-2222-4333-8444-555555555555", "flow": "xtls-rprx-vision", "email": "retained"}},
					"decryption": "none",
				},
				"streamSettings": map[string]any{
					"network":         "tcp",
					"security":        "reality",
					"realitySettings": realitySettings,
				},
			},
		},
		"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal retained config: %v", err)
	}
	return raw
}

// installWithDeploymentDNS drives the real Install preflight through the real
// deployment-host resolver (scanner.ResolveOnHost over the SSH command
// boundary) and a controlled tunnel dial. Only DNS answers, tunnel routes and
// the SSH/container mock are fixtures; TLS endpoints are real loopback TLS 1.3
// servers.
func installWithDeploymentDNS(
	t *testing.T,
	serverID int64,
	retained []byte,
	params map[string]any,
	mockSSH *dnsAnsweringSSH,
	routes map[string]string,
	rootCAs *x509.CertPool,
) (*models.Server, func() []string, error) {
	t.Helper()
	mockSSH.files[XrayConfigPath] = append([]byte(nil), retained...)
	env, dialed := routedRevalidationEnv(nil, routes, rootCAs)
	env.resolveHost = scanner.ResolveOnHost(mockSSH)
	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	mgr.SetTargetRevalidator(func(ctx context.Context, _ ssh.SSHClient, host string, scope RealityEndpointScope, ev *models.VLESSTargetScanEvidence) error {
		return revalidateSelectedTarget(ctx, host, scope, ev, env)
	})
	mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
		return 15, nil
	})
	server := &models.Server{
		ID:   serverID,
		Host: "198.51.100.5",
		Protocols: map[string]any{
			models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": "example.com"},
		},
	}
	err := mgr.Install(context.Background(), server, params)
	return server, dialed, err
}

// installWithRetainedConfig runs the Install preflight over a retained config
// with an instrumented revalidation hook, so a refusal can be checked to
// happen before any target lookup, config upload or host mutation.
func installWithRetainedConfig(t *testing.T, serverID int64, retained []byte, params map[string]any) (*dnsAnsweringSSH, *models.Server, *int, error) {
	t.Helper()
	mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient()}
	mockSSH.files[XrayConfigPath] = append([]byte(nil), retained...)
	revalidationCalls := 0
	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	mgr.SetTargetRevalidator(func(context.Context, ssh.SSHClient, string, RealityEndpointScope, *models.VLESSTargetScanEvidence) error {
		revalidationCalls++
		return nil
	})
	mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
		return 15, nil
	})
	server := &models.Server{
		ID:   serverID,
		Host: "198.51.100.5",
		Protocols: map[string]any{
			models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": "example.com"},
		},
	}
	err := mgr.Install(context.Background(), server, params)
	return mockSSH, server, &revalidationCalls, err
}

// TestXrayInstall_RefusesUnavailableAddressFamilyLookupBeforeUpload proves the
// deployment-side observation refuses an A-success/AAAA-failure lookup before
// any config upload, while a legitimate A-only host and a compatible
// dual-stack host still install and probe every resolved endpoint.
func TestXrayInstall_RefusesUnavailableAddressFamilyLookupBeforeUpload(t *testing.T) {
	const target = "family-surface.example.net"
	const serverHost = "198.51.100.5"

	t.Run("A answer with a failed AAAA lookup refuses before upload", func(t *testing.T) {
		mockSSH := &dnsAnsweringSSH{
			mockXraySSHClient: newMockXraySSHClient(),
			replies: deploymentDNSReplies(target,
				surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
				"Host "+target+" not found: 2(SERVFAIL)\n", 1),
		}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		oldCfg := setupInitialXrayConfig(t, "d2222222-2222-4333-8444-555555555555")
		server, dialed, err := installWithDeploymentDNS(t, 970, oldCfg, map[string]any{
			"port": 8443,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8443",
				ServerName: target,
				Flow:       "xtls-rprx-vision",
			},
		}, mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an unavailable address family", err)
		}
		for _, want := range []string{"IPv6 (AAAA)", "resolver exited 1"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if cmds := strings.Join(mockSSH.issuedDNSCommands(), "\n"); !strings.Contains(cmds, "-t AAAA") || !strings.Contains(cmds, "-t A '") {
			t.Fatalf("DNS commands = %q, want the probe and both family lookups issued", cmds)
		}
		if len(dialed()) != 0 {
			t.Fatalf("dialed %v, want no probe of an incompletely observed host", dialed())
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, oldCfg, server)
		if server.Host != serverHost {
			t.Fatalf("server host = %q, want %q", server.Host, serverHost)
		}
	})

	t.Run("authoritative A-only host installs and keeps the hostname", func(t *testing.T) {
		mockSSH := &dnsAnsweringSSH{
			mockXraySSHClient: newMockXraySSHClient(),
			replies: deploymentDNSReplies(target,
				surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
				surfaceHostVerboseReply(target, "AAAA", "NOERROR", nil, []string{surfaceDNSSOA(target)}), 0),
		}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		oldCfg := setupInitialXrayConfig(t, "d3333333-2222-4333-8444-555555555555")
		_, dialed, err := installWithDeploymentDNS(t, 971, oldCfg, map[string]any{
			"port": 8443,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8443",
				ServerName: target,
				Flow:       "xtls-rprx-vision",
			},
		}, mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (authoritative A-only host): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the A endpoint", got)
		}
		uploaded, ok := mockSSH.files[XrayConfigPath]
		if !ok {
			t.Fatal("config was not uploaded")
		}
		parsed, err := ParseXrayConfig(uploaded)
		if err != nil {
			t.Fatalf("ParseXrayConfig: %v", err)
		}
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if reality.Dest != target+":443" {
			t.Fatalf("dest = %q, want the hostname %q", reality.Dest, target+":443")
		}
		if len(reality.ServerNames) != 1 || reality.ServerNames[0] != target {
			t.Fatalf("serverNames = %v, want [%s]", reality.ServerNames, target)
		}
	})

	t.Run("compatible dual-stack host probes every resolved endpoint", func(t *testing.T) {
		mockSSH := &dnsAnsweringSSH{
			mockXraySSHClient: newMockXraySSHClient(),
			replies: deploymentDNSReplies(target,
				surfaceHostVerboseReply(target, "A", "NOERROR", []string{
					surfaceDNSRecord(target, "A", "192.0.2.9"),
					surfaceDNSRecord(target, "A", "192.0.2.10"),
				}, nil), 0,
				surfaceHostVerboseReply(target, "AAAA", "NOERROR", []string{surfaceDNSRecord(target, "AAAA", "2001:db8::20")}, nil), 0),
		}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		oldCfg := setupInitialXrayConfig(t, "d4444444-2222-4333-8444-555555555555")
		evidence := compatibleTargetEvidence(target, []string{"192.0.2.9", "192.0.2.10", "2001:db8::20"})
		_, dialed, err := installWithDeploymentDNS(t, 972, oldCfg, map[string]any{
			"port": 8443,
			"vless_options": &models.VLESSInstallOptions{
				Port:         "8443",
				ServerName:   target,
				Flow:         "xtls-rprx-vision",
				ScanEvidence: evidence,
			},
		}, mockSSH, map[string]string{
			"192.0.2.9": good, "192.0.2.10": good, "2001:db8::20": good,
		}, rootCAs)
		if err != nil {
			t.Fatalf("Install (dual-stack host): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443,192.0.2.10:443,[2001:db8::20]:443" {
			t.Fatalf("dialed = %q, want every resolved endpoint", got)
		}
	})
}

// TestXrayInstall_RefusesRetainedDestinationThatIsNotTheRevalidatedTarget
// proves the preflight checks the endpoint the applied configuration actually
// dials: a retained REALITY destination that differs from the revalidated SNI
// (host, port, IP literal or unparseable) is refused before any target lookup
// or config upload, and a compatible retained destination still installs with
// its hostname intact.
func TestXrayInstall_RefusesRetainedDestinationThatIsNotTheRevalidatedTarget(t *testing.T) {
	const sni = "example.com"
	repair := map[string]any{"port": 8444}

	t.Run("split SNI and destination refuses before any lookup or upload", func(t *testing.T) {
		retained := retainedRealityConfig(t, []string{sni}, "tls-origin.example.net:443")
		mockSSH, server, calls, err := installWithRetainedConfig(t, 980, retained, repair)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a retained destination that is not the checked target", err)
		}
		for _, want := range []string{"tls-origin.example.net:443", sni} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want a refusal before any target lookup", *calls)
		}
		if cmds := mockSSH.issuedDNSCommands(); len(cmds) != 0 {
			t.Fatalf("DNS commands = %v, want none before the refusal", cmds)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("re-requesting the retained SNI still refuses a split destination", func(t *testing.T) {
		retained := retainedRealityConfig(t, []string{sni}, "tls-origin.example.net:443")
		params := map[string]any{
			"port":          8444,
			"vless_options": &models.VLESSInstallOptions{Port: "8444", ServerName: sni},
		}
		mockSSH, server, calls, err := installWithRetainedConfig(t, 981, retained, params)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation", err)
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before lookup", *calls)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("destination on another port refuses", func(t *testing.T) {
		retained := retainedRealityConfig(t, []string{sni}, sni+":8443")
		mockSSH, server, calls, err := installWithRetainedConfig(t, 982, retained, repair)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an unmeasured destination port", err)
		}
		if !strings.Contains(err.Error(), "8443") || !strings.Contains(err.Error(), "443") {
			t.Fatalf("error = %q, want the refused and measured ports named", err.Error())
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before lookup", *calls)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("IP literal destination refuses", func(t *testing.T) {
		retained := retainedRealityConfig(t, []string{sni}, "192.0.2.9:443")
		mockSSH, server, calls, err := installWithRetainedConfig(t, 983, retained, repair)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a pinned destination IP", err)
		}
		if !strings.Contains(err.Error(), "192.0.2.9:443") {
			t.Fatalf("error = %q, want the refused destination named", err.Error())
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before lookup", *calls)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("destination without a port refuses", func(t *testing.T) {
		retained := retainedRealityConfig(t, []string{sni}, sni)
		mockSSH, server, calls, err := installWithRetainedConfig(t, 984, retained, repair)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an unparseable destination", err)
		}
		if !strings.Contains(err.Error(), "not a dialable host:port") {
			t.Fatalf("error = %q, want an unparseable-destination refusal", err.Error())
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before lookup", *calls)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("retained config without serverNames refuses", func(t *testing.T) {
		retained := retainedRealityConfig(t, []string{}, sni+":443")
		mockSSH, server, calls, err := installWithRetainedConfig(t, 985, retained, repair)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation when the presented SNI cannot be established", err)
		}
		if !strings.Contains(err.Error(), "no server_name") {
			t.Fatalf("error = %q, want the missing retained server_name named", err.Error())
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before lookup", *calls)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("compatible retained destination installs with its hostname intact", func(t *testing.T) {
		retained := retainedRealityConfig(t, []string{sni}, sni+":443")
		mockSSH := &dnsAnsweringSSH{
			mockXraySSHClient: newMockXraySSHClient(),
			replies: deploymentDNSReplies(sni,
				surfaceHostVerboseReply(sni, "A", "NOERROR", []string{surfaceDNSRecord(sni, "A", "192.0.2.9")}, nil), 0,
				surfaceHostVerboseReply(sni, "AAAA", "NOERROR", nil, []string{surfaceDNSSOA(sni)}), 0),
		}
		cert, rootCAs := revalidationTestCertificate(t, sni)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 986, retained, repair, mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (compatible retained destination): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved destination endpoint", got)
		}
		uploaded, ok := mockSSH.files[XrayConfigPath]
		if !ok {
			t.Fatal("config was not uploaded")
		}
		parsed, err := ParseXrayConfig(uploaded)
		if err != nil {
			t.Fatalf("ParseXrayConfig: %v", err)
		}
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if reality.Dest != sni+":443" || strings.Contains(reality.Dest, "192.0.2.9") {
			t.Fatalf("dest = %q, want the retained hostname %q (never an IP)", reality.Dest, sni+":443")
		}
		if len(reality.ServerNames) != 1 || reality.ServerNames[0] != sni {
			t.Fatalf("serverNames = %v, want [%s]", reality.ServerNames, sni)
		}
		if parsed.Inbounds[0].Port != 8444 {
			t.Fatalf("listen port = %d, want the requested repair port 8444", parsed.Inbounds[0].Port)
		}
	})
}

// TestRevalidateSelectedTarget_CompatibleMultiAnswerIsOrderAndDuplicateIndependent
// keeps the compatible positive for a multi-answer hostname: every resolved
// endpoint is probed once in canonical order, independent of resolver answer
// order or duplicates, and IPv6 evidence is accepted.
func TestRevalidateSelectedTarget_CompatibleMultiAnswerIsOrderAndDuplicateIndependent(t *testing.T) {
	const domain = "multi-answer-target.example.net"
	const serverHost = "198.51.100.5"
	cert, rootCAs := revalidationTestCertificate(t, domain)
	good := startRevalidationTLSServer(t, cert, nil)
	evidence := compatibleTargetEvidence(domain, []string{"2001:db8::20", "192.0.2.10", "192.0.2.9", "192.0.2.9"})
	answers := [][]string{
		{"192.0.2.10", "192.0.2.9", "192.0.2.10", "2001:db8::20"},
		{"2001:db8::20", "192.0.2.9", "192.0.2.10", "192.0.2.9"},
	}
	for _, answer := range answers {
		env, dialed := routedRevalidationEnv(parseResolvedIPs(answer...), map[string]string{
			"192.0.2.9": good, "192.0.2.10": good, "2001:db8::20": good,
		}, rootCAs)
		if err := revalidateSelectedTarget(context.Background(), serverHost, tcpEndpointScope(domain), evidence, env); err != nil {
			t.Fatalf("revalidateSelectedTarget (answer %v): %v", answer, err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443,192.0.2.10:443,[2001:db8::20]:443" {
			t.Fatalf("dialed = %q, want the canonical endpoint set probed once each", got)
		}
	}
}

// TestRevalidateSelectedTarget_GeographyDoesNotVetoCompatibleTarget proves a
// compatible non-local manual or scanned target is measured by deployment DNS
// and TLS, while a real TLS incompatibility is still refused after probing.
func TestRevalidateSelectedTarget_GeographyDoesNotVetoCompatibleTarget(t *testing.T) {
	const domain = "nonlocal-target.example.net"
	const serverHost = "198.51.100.5"
	geoDB := nonLocalGeoDB(t)
	cert, rootCAs := revalidationTestCertificate(t, domain)
	good := startRevalidationTLSServer(t, cert, nil)
	bad := startRevalidationTLSServer(t, cert, []string{"http/1.1"})

	t.Run("compatible manual target passes", func(t *testing.T) {
		env, dialed := routedRevalidationEnv(parseResolvedIPs("192.0.2.9"), map[string]string{"192.0.2.9": good}, rootCAs)
		env.geoDB = geoDB
		if err := revalidateSelectedTarget(context.Background(), serverHost, tcpEndpointScope(domain), nil, env); err != nil {
			t.Fatalf("revalidateSelectedTarget: %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved endpoint probed", got)
		}
	})

	t.Run("compatible scanned target passes", func(t *testing.T) {
		env, dialed := routedRevalidationEnv(parseResolvedIPs("192.0.2.9"), map[string]string{"192.0.2.9": good}, rootCAs)
		env.geoDB = geoDB
		evidence := compatibleTargetEvidence(domain, []string{"192.0.2.9"})
		if err := revalidateSelectedTarget(context.Background(), serverHost, tcpEndpointScope(domain), evidence, env); err != nil {
			t.Fatalf("revalidateSelectedTarget: %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved endpoint probed", got)
		}
	})

	t.Run("real TLS incompatibility is still refused after probing", func(t *testing.T) {
		env, dialed := routedRevalidationEnv(parseResolvedIPs("192.0.2.9"), map[string]string{"192.0.2.9": bad}, rootCAs)
		env.geoDB = geoDB
		err := revalidateSelectedTarget(context.Background(), serverHost, tcpEndpointScope(domain), nil, env)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation", err)
		}
		if !strings.Contains(err.Error(), "is not compatible from the deployment host") {
			t.Fatalf("error = %q, want deployment-host incompatibility reason", err.Error())
		}
		if len(dialed()) == 0 {
			t.Fatal("a geo mismatch must not short-circuit the TLS compatibility check")
		}
	})
}

// TestXrayInstall_RetainsCompatibleNonLocalTarget proves a repair that keeps an
// existing non-local hostname still applies when its deployment DNS/TLS is
// compatible; geography does not veto the retained target.
func TestXrayInstall_RetainsCompatibleNonLocalTarget(t *testing.T) {
	const target = "example.com"
	const serverHost = "198.51.100.5"
	geoDB := nonLocalGeoDB(t)
	good, rootCAs := revalidationTLSServer(t, target, nil)
	env, _ := routedRevalidationEnv(parseResolvedIPs("192.0.2.9"), map[string]string{"192.0.2.9": good}, rootCAs)
	env.geoDB = geoDB

	mockSSH := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "a2222222-2222-4333-8444-555555555555")
	mockSSH.files[XrayConfigPath] = append([]byte(nil), oldCfg...)
	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	mgr.SetTargetRevalidator(func(ctx context.Context, _ ssh.SSHClient, host string, scope RealityEndpointScope, ev *models.VLESSTargetScanEvidence) error {
		return revalidateSelectedTarget(ctx, host, scope, ev, env)
	})
	probeCalled := false
	mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
		probeCalled = true
		return 15, nil
	})
	server := &models.Server{
		ID:   962,
		Host: serverHost,
		Protocols: map[string]any{
			models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": target},
		},
	}
	if err := mgr.Install(context.Background(), server, map[string]any{
		"port": 8443,
		"vless_options": &models.VLESSInstallOptions{
			Port: "8443",
			Flow: "xtls-rprx-vision",
		},
	}); err != nil {
		t.Fatalf("Install (retained compatible target): %v", err)
	}
	if !probeCalled {
		t.Fatal("post-apply readiness probe was not invoked")
	}
	uploaded, ok := mockSSH.files[XrayConfigPath]
	if !ok {
		t.Fatal("config was not uploaded")
	}
	parsed, err := ParseXrayConfig(uploaded)
	if err != nil {
		t.Fatalf("ParseXrayConfig: %v", err)
	}
	reality := parsed.Inbounds[0].StreamSettings.RealitySettings
	if len(reality.ServerNames) != 1 || reality.ServerNames[0] != target {
		t.Fatalf("retained serverNames = %v, want [%s]", reality.ServerNames, target)
	}
	if reality.Dest != target+":443" {
		t.Fatalf("retained dest = %q, want %q", reality.Dest, target+":443")
	}
}
