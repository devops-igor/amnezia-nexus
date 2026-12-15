package xray

import (
	"bytes"
	"context"
	"crypto/x509"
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
	mgr.SetTargetRevalidator(func(ctx context.Context, _ ssh.SSHClient, host, selected string, ev *models.VLESSTargetScanEvidence) error {
		return revalidateSelectedTarget(ctx, host, selected, ev, env)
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
		if err := revalidateSelectedTarget(context.Background(), serverHost, domain, evidence, env); err != nil {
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
		if err := revalidateSelectedTarget(context.Background(), serverHost, domain, nil, env); err != nil {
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
		if err := revalidateSelectedTarget(context.Background(), serverHost, domain, evidence, env); err != nil {
			t.Fatalf("revalidateSelectedTarget: %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved endpoint probed", got)
		}
	})

	t.Run("real TLS incompatibility is still refused after probing", func(t *testing.T) {
		env, dialed := routedRevalidationEnv(parseResolvedIPs("192.0.2.9"), map[string]string{"192.0.2.9": bad}, rootCAs)
		env.geoDB = geoDB
		err := revalidateSelectedTarget(context.Background(), serverHost, domain, nil, env)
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
	mgr.SetTargetRevalidator(func(ctx context.Context, _ ssh.SSHClient, host, selected string, ev *models.VLESSTargetScanEvidence) error {
		return revalidateSelectedTarget(ctx, host, selected, ev, env)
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
