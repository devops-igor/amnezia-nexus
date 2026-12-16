package xray

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// revalidationTLSServer starts a real TLS 1.3 endpoint for the target domain and
// returns its address and the CA pool that trusts it. The scan path performs a
// real TLS handshake against it; only the tunnel to the deployment host is
// controlled by the test's DialContext.
func revalidationTLSServer(t *testing.T, domain string, nextProtos []string) (string, *x509.CertPool) {
	t.Helper()
	cert, rootCAs := revalidationTestCertificate(t, domain)
	return startRevalidationTLSServer(t, cert, nextProtos), rootCAs
}

func startRevalidationTLSServer(t *testing.T, cert tls.Certificate, nextProtos []string) string {
	t.Helper()
	if nextProtos == nil {
		nextProtos = []string{"h2", "http/1.1"}
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   nextProtos,
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func revalidationTestCertificate(t *testing.T, domain string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Revalidation Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caBytes, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caBytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("11.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	srvBytes, err := x509.CreateCertificate(rand.Reader, srvTemplate, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{srvBytes}, PrivateKey: srvKey}, pool
}

// controlledRevalidationEnv is the deployment-equivalent environment with the
// resolver answer and tunnel destination controlled by the test. The resolver
// returns the supplied address set and the dial context connects to the local
// TLS endpoint, standing in for the SSH direct-tcpip tunnel.
func controlledRevalidationEnv(resolved []net.IP, dialAddr string, rootCAs *x509.CertPool) targetRevalidationEnv {
	return targetRevalidationEnv{
		resolveHost: func(context.Context, string) ([]net.IP, error) {
			return resolved, nil
		},
		dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, dialAddr)
		},
		rootCAs: rootCAs,
	}
}

func compatibleTargetEvidence(domain string, resolvedIPs []string) *models.VLESSTargetScanEvidence {
	return &models.VLESSTargetScanEvidence{
		Domain:              domain,
		ResolvedIPs:         resolvedIPs,
		ScannedAt:           time.Now().UTC().Format(time.RFC3339),
		Scope:               "ssh_tunneled_proximity",
		Status:              "ok",
		TLS13:               true,
		X25519:              true,
		ALPNH2:              true,
		NegotiationMeasured: true,
	}
}

// TestRevalidateSelectedTarget_CompatibleEvidenceAndChangedAddressSet covers the
// material-change definition: the scanned address set and the compatible TLS
// profile must still hold in the deployment-equivalent environment.
func TestRevalidateSelectedTarget_CompatibleEvidenceAndChangedAddressSet(t *testing.T) {
	const domain = "revalidation.example.net"
	const serverHost = "192.0.2.200"

	t.Run("matching compatible target passes the real scan probe", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, nil)
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs)
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		if err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, env); err != nil {
			t.Fatalf("revalidateSelectedTarget: %v", err)
		}
	})

	t.Run("native deployment-host scan evidence passes the real scan probe", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, nil)
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs)
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		evidence.Scope = "deployment_host_native"
		if err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, env); err != nil {
			t.Fatalf("revalidateSelectedTarget with native evidence: %v", err)
		}
	})

	t.Run("a different resolved address set fails with the change named", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, nil)
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.2")}, dialAddr, rootCAs)
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, env)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation", err)
		}
		for _, want := range []string{"resolved address set changed since the scan", "11.0.0.1", "11.0.0.2"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not mention %q", err.Error(), want)
			}
		}
	})

	t.Run("a changed TLS profile fails with the scan-change reason", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, []string{"http/1.1"})
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs)
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, env)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation", err)
		}
		if !strings.Contains(err.Error(), "TLS profile changed since the scan") {
			t.Fatalf("error = %q, want TLS profile change reason", err.Error())
		}
	})
}

// TestRevalidateSelectedTarget_InvalidEvidenceFailsBeforeProbing proves invalid
// or unknown evidence is refused without dialing or resolving anything.
func TestRevalidateSelectedTarget_InvalidEvidenceFailsBeforeProbing(t *testing.T) {
	const domain = "revalidation.example.net"
	newEnv := func() (targetRevalidationEnv, *int) {
		calls := 0
		return targetRevalidationEnv{
			resolveHost: func(context.Context, string) ([]net.IP, error) {
				calls++
				return nil, errors.New("resolver must not be called")
			},
			dialContext: func(context.Context, string, string) (net.Conn, error) {
				calls++
				return nil, errors.New("dialer must not be called")
			},
		}, &calls
	}

	tests := []struct {
		name     string
		evidence *models.VLESSTargetScanEvidence
		want     string
	}{
		{
			name:     "evidence for another domain",
			evidence: compatibleTargetEvidence("other.example.net", []string{"11.0.0.1"}),
			want:     "not the selected target",
		},
		{
			name: "panel-side evidence",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
				e.Scope = "panel_side_proximity"
				return e
			}(),
			want: "not measured from the deployment host",
		},
		{
			name: "missing measurement time",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
				e.ScannedAt = ""
				return e
			}(),
			want: "no valid measurement time",
		},
		{
			name: "incompatible evidence",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
				e.X25519 = false
				return e
			}(),
			want: "does not describe a compatible target",
		},
		{
			name: "missing address set",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := compatibleTargetEvidence(domain, nil)
				e.ResolvedIPs = nil
				return e
			}(),
			want: "no resolved address set",
		},
		{
			name: "invalid address entry",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := compatibleTargetEvidence(domain, []string{"not-an-ip"})
				return e
			}(),
			want: "invalid resolved address",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, calls := newEnv()
			err := revalidateSelectedTarget(context.Background(), "192.0.2.200", targetScope(domain), tt.evidence, env)
			if !errors.Is(err, ErrTargetRevalidation) {
				t.Fatalf("error = %v, want ErrTargetRevalidation", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want %q", err.Error(), tt.want)
			}
			if *calls != 0 {
				t.Fatalf("invalid evidence must be refused before resolving or probing; calls = %d", *calls)
			}
		})
	}
}

// TestRevalidateSelectedTarget_ManualTargetUsesFreshCheck covers manually
// entered targets: no scan evidence to compare, but the same fresh
// deployment-environment compatibility check applies.
func TestRevalidateSelectedTarget_ManualTargetUsesFreshCheck(t *testing.T) {
	const domain = "manual-target.example.net"
	const serverHost = "192.0.2.201"

	t.Run("compatible manual target passes", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, nil)
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs)
		if err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), nil, env); err != nil {
			t.Fatalf("revalidateSelectedTarget: %v", err)
		}
	})

	t.Run("incompatible manual target is refused", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, []string{"http/1.1"})
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs)
		err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), nil, env)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation", err)
		}
		if !strings.Contains(err.Error(), "is not compatible from the deployment host") {
			t.Fatalf("error = %q, want deployment-host incompatibility reason", err.Error())
		}
	})

	t.Run("a resolver failure cannot be completed and refuses", func(t *testing.T) {
		env := targetRevalidationEnv{
			resolveHost: func(context.Context, string) ([]net.IP, error) {
				return nil, errors.New("resolver exited 2")
			},
			dialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("must not dial")
			},
		}
		err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), nil, env)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation", err)
		}
		if !strings.Contains(err.Error(), "could not be resolved from the deployment host") {
			t.Fatalf("error = %q, want resolution failure reason", err.Error())
		}
	})
}

// orderedRestoreMock records upload and container-restore ordering so the test
// can prove the previous configuration bytes are restored before the previous
// container is started again.
type orderedRestoreMock struct {
	*mockXraySSHClient
	mu     sync.Mutex
	events []string
}

func (m *orderedRestoreMock) UploadSudoFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode) error {
	m.mu.Lock()
	m.events = append(m.events, fmt.Sprintf("upload:%s:%o", remotePath, mode))
	m.mu.Unlock()
	return m.mockXraySSHClient.UploadSudoFile(ctx, remotePath, content, mode)
}

func (m *orderedRestoreMock) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "docker rename") && strings.Contains(cmd, "'amnezia-xray-backup' 'amnezia-xray'") {
		m.mu.Lock()
		m.events = append(m.events, "restore-container")
		m.mu.Unlock()
	}
	return m.mockXraySSHClient.RunSudoCommand(ctx, cmd)
}

func (m *orderedRestoreMock) snapshotEvents() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.events...)
}

// TestXrayInstall_RevalidatesTargetAndAppliesCompatibleTarget drives the whole
// install path with the real scanner/TLS probe, real config rendering and the
// real readiness gate, with SSH commands and the tunnel controlled.
func TestXrayInstall_RevalidatesTargetAndAppliesCompatibleTarget(t *testing.T) {
	const target = "apply-target.example.net"
	dialAddr, rootCAs := revalidationTLSServer(t, target, nil)

	mockSSH := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "a1111111-2222-4333-8444-555555555555")
	mockSSH.files[XrayConfigPath] = append([]byte(nil), oldCfg...)

	var probeParams models.VLESSRealityParams
	probeCalled := false

	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	mgr.SetTargetRevalidator(func(ctx context.Context, client ssh.SSHClient, serverHost string, scope RealityEndpointScope, evidence *models.VLESSTargetScanEvidence) error {
		return revalidateSelectedTarget(ctx, serverHost, scope, evidence, controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs))
	})
	mgr.SetVLESSProbeFunc(func(_ context.Context, _ string, params models.VLESSRealityParams, _ time.Duration) (int64, error) {
		probeCalled = true
		probeParams = params
		return 15, nil
	})

	server := &models.Server{
		ID:   950,
		Host: "192.0.2.150",
		Protocols: map[string]any{
			models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": "example.com"},
		},
	}
	installParams := map[string]any{
		"port": 8443,
		"vless_options": &models.VLESSInstallOptions{
			Port:         "8443",
			ServerName:   target,
			Flow:         "xtls-rprx-vision",
			ScanEvidence: compatibleTargetEvidence(target, []string{"11.0.0.1"}),
		},
	}
	if err := mgr.Install(context.Background(), server, installParams); err != nil {
		t.Fatalf("Install: %v", err)
	}

	if !probeCalled {
		t.Fatal("post-apply readiness probe was not invoked")
	}
	if probeParams.ServerName != target {
		t.Fatalf("readiness probe server_name = %q, want %q", probeParams.ServerName, target)
	}

	uploaded, ok := mockSSH.files[XrayConfigPath]
	if !ok {
		t.Fatal("config was not uploaded")
	}
	parsed, err := ParseXrayConfig(uploaded)
	if err != nil {
		t.Fatalf("ParseXrayConfig: %v", err)
	}
	inbound := parsed.Inbounds[0]
	if got := inbound.StreamSettings.RealitySettings.ServerNames; len(got) != 1 || got[0] != target {
		t.Fatalf("serverNames = %v, want [%s] (hostname-based configuration)", got, target)
	}
	if got := inbound.StreamSettings.RealitySettings.Dest; got != target+".:443" {
		t.Fatalf("dest = %q, want %q (absolute hostname, not a resolved IP)", got, target+".:443")
	}
	if strings.Contains(uploadedTargetText(inbound), "11.0.0.1") {
		t.Fatal("revalidation must not record the resolved IP as the configured target")
	}
	if len(inbound.Settings.Clients) != 1 || inbound.Settings.Clients[0].ID != "a1111111-2222-4333-8444-555555555555" {
		t.Fatalf("existing clients were not preserved: %+v", inbound.Settings.Clients)
	}
	oldParsed, err := ParseXrayConfig(oldCfg)
	if err != nil {
		t.Fatalf("ParseXrayConfig(old): %v", err)
	}
	if inbound.StreamSettings.RealitySettings.PrivateKey != oldParsed.Inbounds[0].StreamSettings.RealitySettings.PrivateKey {
		t.Fatal("existing REALITY private key was not preserved")
	}
	protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
	if protoMeta["server_name"] != target {
		t.Fatalf("recorded server_name = %v, want hostname %q", protoMeta["server_name"], target)
	}
}

func uploadedTargetText(inbound XrayInbound) string {
	return inbound.StreamSettings.RealitySettings.Dest + " " + strings.Join(inbound.StreamSettings.RealitySettings.ServerNames, " ")
}

// TestXrayInstall_FailsSafelyOnChangedDNS proves a target whose resolved address
// set changed since the scan is refused before any configuration change, with
// the previous working configuration intact.
func TestXrayInstall_FailsSafelyOnChangedDNS(t *testing.T) {
	const target = "moved-target.example.net"
	dialAddr, rootCAs := revalidationTLSServer(t, target, nil)

	mockSSH := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "b1111111-2222-4333-8444-555555555555")
	mockSSH.files[XrayConfigPath] = append([]byte(nil), oldCfg...)

	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	mgr.SetTargetRevalidator(func(ctx context.Context, client ssh.SSHClient, serverHost string, scope RealityEndpointScope, evidence *models.VLESSTargetScanEvidence) error {
		// The scan recorded 11.0.0.1; the deployment host now resolves 11.0.0.2.
		return revalidateSelectedTarget(ctx, serverHost, scope, evidence, controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.2")}, dialAddr, rootCAs))
	})
	probeCalled := false
	mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
		probeCalled = true
		return 15, nil
	})

	server := &models.Server{
		ID:   951,
		Host: "192.0.2.151",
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
			ScanEvidence: compatibleTargetEvidence(target, []string{"11.0.0.1"}),
		},
	})
	if !errors.Is(err, ErrTargetRevalidation) {
		t.Fatalf("error = %v, want ErrTargetRevalidation", err)
	}
	if !strings.Contains(err.Error(), "resolved address set changed since the scan") {
		t.Fatalf("error = %q, want changed address set reason", err.Error())
	}
	if probeCalled {
		t.Fatal("post-apply readiness must not run when revalidation fails")
	}
	if !bytes.Equal(mockSSH.files[XrayConfigPath], oldCfg) {
		t.Fatal("a failed revalidation must leave the previous configuration bytes intact")
	}
	for _, cmd := range mockSSH.commands {
		for _, forbidden := range []string{"docker run", "docker stop", "docker rename", "mkdir -p"} {
			if strings.Contains(cmd, forbidden) {
				t.Fatalf("a failed revalidation must not mutate the host; found %q in %q", forbidden, cmd)
			}
		}
	}
	protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
	if protoMeta["server_name"] != "example.com" {
		t.Fatalf("recorded server_name changed after refusal: %v", protoMeta["server_name"])
	}
}

// TestXrayInstall_RollsBackAfterFailedReadiness proves a failed post-apply
// readiness check restores the previous configuration (clients and credentials
// included) before restarting the previous container, and reports the outcome
// as a readiness refusal that can be surfaced to the operator.
func TestXrayInstall_RollsBackAfterFailedReadiness(t *testing.T) {
	const target = "readiness-target.example.net"
	dialAddr, rootCAs := revalidationTLSServer(t, target, nil)

	baseMock := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "c1111111-2222-4333-8444-555555555555")
	baseMock.files[XrayConfigPath] = append([]byte(nil), oldCfg...)

	ordered := &orderedRestoreMock{mockXraySSHClient: baseMock}

	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: ordered}, awg.NewServerLockRegistry())
	mgr.SetTargetRevalidator(func(ctx context.Context, client ssh.SSHClient, serverHost string, scope RealityEndpointScope, evidence *models.VLESSTargetScanEvidence) error {
		return revalidateSelectedTarget(ctx, serverHost, scope, evidence, controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs))
	})
	mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
		return 0, errors.New("readiness handshake refused")
	})

	server := &models.Server{
		ID:   952,
		Host: "192.0.2.152",
		Protocols: map[string]any{
			models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": "example.com"},
		},
	}
	err := mgr.Install(context.Background(), server, map[string]any{
		"port": 9443,
		"vless_options": &models.VLESSInstallOptions{
			Port:         "9443",
			ServerName:   target,
			Flow:         "xtls-rprx-vision",
			ScanEvidence: compatibleTargetEvidence(target, []string{"11.0.0.1"}),
		},
	})
	if err == nil {
		t.Fatal("expected a failed readiness check to fail the install")
	}
	if !errors.Is(err, ErrXrayReadiness) {
		t.Fatalf("error = %v, want ErrXrayReadiness", err)
	}
	if errors.Is(err, ErrXrayRollback) {
		t.Fatalf("error = %v, rollback unexpectedly failed", err)
	}
	if errors.Is(err, ErrXrayFreshInstallLeftover) || errors.Is(err, ErrXrayConfigRestoredCleanupUnconfirmed) {
		t.Fatalf("error = %v, an established rollback must carry no other recovery outcome", err)
	}
	if !strings.Contains(err.Error(), "rolled back to previous container") {
		t.Fatalf("error = %q, want rolled-back outcome", err.Error())
	}
	if !bytes.Equal(baseMock.files[XrayConfigPath], oldCfg) {
		t.Fatal("rollback must restore the previous configuration bytes")
	}
	events := ordered.snapshotEvents()
	restoreIdx := -1
	for i, event := range events {
		if event == "restore-container" {
			restoreIdx = i
			break
		}
	}
	if restoreIdx <= 0 {
		t.Fatalf("expected a container restore event after a configuration restore, got events %v", events)
	}
	if want := "upload:" + XrayConfigPath + ":600"; events[restoreIdx-1] != want {
		t.Fatalf("event before container restore = %q, want %q (previous config restored before restart)", events[restoreIdx-1], want)
	}
	restored, err := ParseXrayConfig(baseMock.files[XrayConfigPath])
	if err != nil {
		t.Fatalf("ParseXrayConfig(restored): %v", err)
	}
	restoredInbound := restored.Inbounds[0]
	if restoredInbound.Port != 8443 {
		t.Fatalf("restored port = %d, want 8443", restoredInbound.Port)
	}
	if got := restoredInbound.StreamSettings.RealitySettings.ServerNames; len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("restored serverNames = %v, want [example.com]", got)
	}
	if len(restoredInbound.Settings.Clients) != 1 || restoredInbound.Settings.Clients[0].ID != "c1111111-2222-4333-8444-555555555555" {
		t.Fatalf("restored clients = %+v, want the pre-existing client preserved", restoredInbound.Settings.Clients)
	}
	if !baseMock.dockerAlive || baseMock.backupContainerAlive {
		t.Fatalf("container state after rollback: alive=%v backup=%v, want previous container restored and backup removed",
			baseMock.dockerAlive, baseMock.backupContainerAlive)
	}
	if !hasCmd(baseMock.commands, "docker rename", "'amnezia-xray-backup' 'amnezia-xray'") {
		t.Fatalf("rollback must rename the backup container back; commands: %v", baseMock.commands)
	}
	if !hasCmd(baseMock.commands, "docker start", "amnezia-xray") {
		t.Fatalf("rollback must restart the previous container; commands: %v", baseMock.commands)
	}
	protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
	if protoMeta["server_name"] != "example.com" {
		t.Fatalf("durable metadata changed after failed readiness: server_name=%v", protoMeta["server_name"])
	}
}

// rollbackRestoreFailMock fails the configuration restore upload during
// rollback (the second config upload) so the rollback-failure outcome is
// observable.
type rollbackRestoreFailMock struct {
	*mockXraySSHClient
	mu      sync.Mutex
	uploads int
}

func (m *rollbackRestoreFailMock) UploadSudoFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode) error {
	m.mu.Lock()
	m.uploads++
	n := m.uploads
	m.mu.Unlock()
	if n >= 2 {
		return errors.New("remote disk full")
	}
	return m.mockXraySSHClient.UploadSudoFile(ctx, remotePath, content, mode)
}

// TestXrayInstall_RollbackFailureIsReportedAsRollbackFailure proves the
// readiness refusal also carries the rollback-failure outcome when restoring
// the previous configuration fails.
func TestXrayInstall_RollbackFailureIsReportedAsRollbackFailure(t *testing.T) {
	baseMock := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "e1111111-2222-4333-8444-555555555555")
	baseMock.files[XrayConfigPath] = append([]byte(nil), oldCfg...)
	failing := &rollbackRestoreFailMock{mockXraySSHClient: baseMock}

	mgr := newTestXrayManagerWithServerLocks(&mockXrayPool{client: failing}, awg.NewServerLockRegistry())
	mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
		return 0, errors.New("readiness handshake refused")
	})

	err := mgr.Install(context.Background(), &models.Server{ID: 954, Host: "192.0.2.154"}, map[string]any{
		"port": 8443,
		"vless_options": &models.VLESSInstallOptions{
			Port:       "8443",
			ServerName: "rollback-failure.example.net",
			Flow:       "xtls-rprx-vision",
		},
	})
	if !errors.Is(err, ErrXrayRollback) {
		t.Fatalf("error = %v, want ErrXrayRollback", err)
	}
	if !errors.Is(err, ErrXrayReadiness) {
		t.Fatalf("error = %v, want the readiness trigger preserved", err)
	}
	if !strings.Contains(err.Error(), "rollback failed to restore previous config") {
		t.Fatalf("error = %q, want rollback restore failure detail", err.Error())
	}
}

// TestTargetFailureReasonNamesEachIncompatibility keeps the reason vocabulary
// each incompatible observation maps to covered independently of the scanner.
func TestTargetFailureReasonNamesEachIncompatibility(t *testing.T) {
	tests := []struct {
		name   string
		result scanner.ScanResult
		want   string
	}{
		{
			name:   "uses the scanner reason when present",
			result: scanner.ScanResult{Status: "tls_failed", Reason: "requires ALPN h2 negotiation"},
			want:   "requires ALPN h2 negotiation",
		},
		{
			name:   "unmeasured or failed negotiation",
			result: scanner.ScanResult{Status: "tls_failed"},
			want:   "TLS negotiation failed",
		},
		{
			name:   "missing TLS 1.3",
			result: scanner.ScanResult{Status: "ok", NegotiationMeasured: true, TLS13: false, X25519: true, ALPNH2: true},
			want:   "requires TLS 1.3",
		},
		{
			name:   "missing X25519",
			result: scanner.ScanResult{Status: "ok", NegotiationMeasured: true, TLS13: true, X25519: false, ALPNH2: true},
			want:   "requires X25519 key exchange",
		},
		{
			name:   "missing ALPN h2",
			result: scanner.ScanResult{Status: "ok", NegotiationMeasured: true, TLS13: true, X25519: true, ALPNH2: false},
			want:   "requires ALPN h2 negotiation",
		},
		{
			name:   "other non-compatible status",
			result: scanner.ScanResult{Status: "rejected_geo_mismatch", NegotiationMeasured: true, TLS13: true, X25519: true, ALPNH2: true},
			want:   "target is not compatible",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.result
			if got := targetFailureReason(&result); got != tt.want {
				t.Fatalf("targetFailureReason = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestXrayInstall_FailsClosedWhenTunnelUnavailable uses the production
// deployment-environment path with a client that has no SSH tunnel: the target
// cannot be revalidated there, so the install is refused before any change.
func TestXrayInstall_FailsClosedWhenTunnelUnavailable(t *testing.T) {
	mockSSH := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "d1111111-2222-4333-8444-555555555555")
	mockSSH.files[XrayConfigPath] = append([]byte(nil), oldCfg...)

	// Deliberately no SetTargetRevalidator: the production default runs.
	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	err := mgr.Install(context.Background(), &models.Server{ID: 953, Host: "192.0.2.153"}, map[string]any{
		"port": 8443,
		"vless_options": &models.VLESSInstallOptions{
			Port:       "8443",
			ServerName: "tunnel-target.example.net",
			Flow:       "xtls-rprx-vision",
		},
	})
	if !errors.Is(err, ErrTargetRevalidation) {
		t.Fatalf("error = %v, want ErrTargetRevalidation", err)
	}
	if !strings.Contains(err.Error(), "SSH tunnel to the deployment host is unavailable") {
		t.Fatalf("error = %q, want tunnel-unavailable reason", err.Error())
	}
	if !bytes.Equal(mockSSH.files[XrayConfigPath], oldCfg) {
		t.Fatal("refused revalidation must leave the previous configuration bytes intact")
	}
}
