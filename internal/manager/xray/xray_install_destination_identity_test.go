package xray

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// identityDNSReplies models a deployment-host resolver with a search suffix and
// a higher ndots setting. A lookup for the rooted authorized name answers the
// exact fixture address (or a terminal negative when exactAnswers is false),
// while a lookup for the bare relative name answers a distinct suffix-expanded
// decoy address. The mock records every command so the regression can assert
// only the absolute identity was queried.
func identityDNSReplies(domain, expanded, exactIP, decoyIP string, exactAnswers bool) map[string]dnsReply {
	var exactA []string
	var exactAAuthority []string
	if exactAnswers {
		exactA = []string{surfaceDNSRecord(domain, "A", exactIP)}
	} else {
		exactAAuthority = []string{surfaceDNSSOA("example.net")}
	}
	return map[string]dnsReply{
		"command -v host 2>/dev/null || command -v dig 2>/dev/null || echo none": {out: "/usr/bin/host\n"},
		"LC_ALL=C host -v -t A '" + domain + ".'": {
			out: surfaceHostVerboseReply(domain, "A", "NOERROR", exactA, exactAAuthority),
		},
		"LC_ALL=C host -v -t AAAA '" + domain + ".'": {
			out: surfaceHostVerboseReply(domain, "AAAA", "NOERROR", nil, []string{surfaceDNSSOA("example.net")}),
		},
		"LC_ALL=C host -v -t A '" + domain + "'": {
			out: surfaceHostVerboseReply(expanded, "A", "NOERROR", []string{surfaceDNSRecord(expanded, "A", decoyIP)}, nil),
		},
		"LC_ALL=C host -v -t AAAA '" + domain + "'": {
			out: surfaceHostVerboseReply(expanded, "AAAA", "NOERROR", nil, []string{surfaceDNSSOA("example.net")}),
		},
	}
}

// assertOnlyAbsoluteIdentityQueries fails when any deployment lookup asked for
// the relative or suffix-expanded name instead of the rooted authorized one.
func assertOnlyAbsoluteIdentityQueries(t *testing.T, commands []string, domain, expanded string) {
	t.Helper()
	sawA, sawAAAA := false, false
	for _, cmd := range commands {
		if !strings.HasPrefix(cmd, "LC_ALL=C host ") {
			continue
		}
		if strings.Contains(cmd, "'"+domain+"'") {
			t.Fatalf("deployment DNS command queried the relative name %q: %s", domain, cmd)
		}
		if strings.Contains(cmd, "'"+expanded+"'") {
			t.Fatalf("deployment DNS command queried the suffix-expanded name %q: %s", expanded, cmd)
		}
		if !strings.Contains(cmd, "'"+domain+".'") {
			t.Fatalf("deployment DNS command did not query the absolute identity %q: %s", domain+".", cmd)
		}
		switch {
		case strings.Contains(cmd, "-t A "):
			sawA = true
		case strings.Contains(cmd, "-t AAAA "):
			sawAAAA = true
		}
	}
	if !sawA || !sawAAAA {
		t.Fatalf("DNS commands = %v, want absolute A and AAAA lookups", commands)
	}
}

// assertUploadedAbsoluteDestination parses the uploaded configuration and
// checks both listeners dial the rooted identity on port 443 while serving the
// unchanged SNI.
func assertUploadedAbsoluteDestination(t *testing.T, mockSSH *dnsAnsweringSSH, domain string) *XrayConfig {
	t.Helper()
	uploaded, ok := mockSSH.files[XrayConfigPath]
	if !ok {
		t.Fatal("configuration was not uploaded")
	}
	if _, err := parseManagedTemplate(uploaded); err != nil {
		t.Fatalf("uploaded bytes are not the admitted managed template: %v", err)
	}
	parsed := mustParseXrayConfig(t, uploaded)
	if len(parsed.Inbounds) != 2 {
		t.Fatalf("uploaded listeners = %d, want the managed primary and companion pair", len(parsed.Inbounds))
	}
	for i, inbound := range parsed.Inbounds {
		reality := inbound.StreamSettings.RealitySettings
		host, port, err := net.SplitHostPort(reality.Dest)
		if err != nil {
			t.Fatalf("uploaded inbound %d dest = %q: %v", i, reality.Dest, err)
		}
		if port != "443" || host != domain+"." {
			t.Fatalf("uploaded inbound %d destination = %q, want absolute identity %q", i, reality.Dest, domain+".:443")
		}
		if host == domain || !strings.HasSuffix(host, ".") {
			t.Fatalf("uploaded inbound %d destination host %q is not rooted", i, host)
		}
		if len(reality.ServerNames) != 1 || reality.ServerNames[0] != domain {
			t.Fatalf("uploaded inbound %d serverNames = %v, want unchanged SNI [%s]", i, reality.ServerNames, domain)
		}
		if reality.Xver != 0 || reality.Type != "" || len(reality.Target) != 0 {
			t.Fatalf("uploaded inbound %d carries unsupported origin/framing settings: xver=%d type=%q target=%s",
				i, reality.Xver, reality.Type, string(reality.Target))
		}
	}
	return parsed
}

// assertManagedIdentityPreserved checks the retarget and no-op writes keep both
// listeners' clients, REALITY keys and short IDs from the retained template.
func assertManagedIdentityPreserved(t *testing.T, retained, uploaded *XrayConfig) {
	t.Helper()
	if len(uploaded.Inbounds) != len(retained.Inbounds) {
		t.Fatalf("uploaded listeners = %d, retained = %d", len(uploaded.Inbounds), len(retained.Inbounds))
	}
	for i := range uploaded.Inbounds {
		gotReality := uploaded.Inbounds[i].StreamSettings.RealitySettings
		wantReality := retained.Inbounds[i].StreamSettings.RealitySettings
		if gotReality.PrivateKey != wantReality.PrivateKey {
			t.Fatalf("uploaded inbound %d private key was not preserved", i)
		}
		if !equalStringSlices(gotReality.ShortIDs, wantReality.ShortIDs) {
			t.Fatalf("uploaded inbound %d short IDs = %v, want preserved %v", i, gotReality.ShortIDs, wantReality.ShortIDs)
		}
		gotClients := uploaded.Inbounds[i].Settings.Clients
		wantClients := retained.Inbounds[i].Settings.Clients
		if len(gotClients) != len(wantClients) {
			t.Fatalf("uploaded inbound %d clients = %+v, want preserved %+v", i, gotClients, wantClients)
		}
		for j := range gotClients {
			if gotClients[j] != wantClients[j] {
				t.Fatalf("uploaded inbound %d client %d = %+v, want preserved %+v", i, j, gotClients[j], wantClients[j])
			}
		}
		if uploaded.Inbounds[i].Settings.Decryption != retained.Inbounds[i].Settings.Decryption {
			t.Fatalf("uploaded inbound %d decryption changed", i)
		}
	}
}

// TestXrayInstall_ManagedDestinationMatchesAbsoluteProvenIdentity covers the
// fresh, managed-retarget and existing managed no-op write paths under both
// engine profiles. Each admitted upload must carry the rooted DNS identity the
// deployment preflight proved on both listeners, with the original SNI and the
// retained clients, keys and short IDs. A suffix-only answer refuses with zero
// uploads and no changed state.
func TestXrayInstall_ManagedDestinationMatchesAbsoluteProvenIdentity(t *testing.T) {
	const (
		domain   = "decoy.example.net"
		expanded = domain + ".corp.example.net"
		exactIP  = "11.0.0.9"
		decoyIP  = "11.0.0.10"
		oldSNI   = "old-managed.example.net"
	)
	key, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	shortIDs := []string{"0123456789abcdef", "aabb"}
	clients := []XrayClient{
		{ID: "11111111-2222-4333-8444-555555555555", Flow: "xtls-rprx-vision", Email: "alice"},
	}
	retainedConfig := func(sni, dest string) []byte {
		t.Helper()
		cfg, err := RenderXrayConfig(8443, managedCompanionPort, sni, dest, key, shortIDs, clients)
		if err != nil {
			t.Fatalf("RenderXrayConfig: %v", err)
		}
		return cfg
	}
	cert, rootCAs := revalidationTestCertificate(t, domain)
	good := startRevalidationTLSServer(t, cert, nil)
	routes := map[string]string{exactIP: good, decoyIP: good}

	serverID := int64(12000)
	nextID := func() int64 {
		serverID++
		return serverID
	}
	retargetParams := func(profile string) map[string]any {
		return map[string]any{
			"port":           8444,
			"engine_profile": profile,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8444",
				ServerName: domain,
				Flow:       "xtls-rprx-vision",
			},
		}
	}
	noOpParams := func(profile string) map[string]any {
		return map[string]any{
			"port":           8443,
			"engine_profile": profile,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8443",
				ServerName: domain,
				Flow:       "xtls-rprx-vision",
			},
		}
	}
	freshParams := func(profile string) map[string]any {
		return map[string]any{
			"engine_profile": profile,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8444",
				ServerName: domain,
				Flow:       "xtls-rprx-vision",
			},
		}
	}

	type refusalCase struct {
		name     string
		retained []byte
		params   func(string) map[string]any
	}
	type positiveCase struct {
		name           string
		retained       []byte
		params         func(string) map[string]any
		wantPort       int
		fresh          bool
		wantNoOp       bool
		wantExactBytes bool
	}

	for _, profile := range []string{"legacy", "modern_pq"} {
		t.Run(profile, func(t *testing.T) {
			positiveCases := []positiveCase{
				{
					name:     "fresh install writes the absolute identity",
					params:   freshParams,
					wantPort: 8444,
					fresh:    true,
				},
				{
					name:     "managed retarget writes the absolute identity and preserves the retained identity",
					retained: retainedConfig(oldSNI, oldSNI+":443"),
					params:   retargetParams,
					wantPort: 8444,
				},
				{
					name:     "existing managed no-op upgrades a relative destination and preserves the retained identity",
					retained: retainedConfig(domain, domain+":443"),
					params:   noOpParams,
					wantPort: 8443,
					wantNoOp: true,
				},
				{
					name:           "existing managed no-op with the absolute destination keeps the exact bytes",
					retained:       retainedConfig(domain, domain+".:443"),
					params:         noOpParams,
					wantPort:       8443,
					wantNoOp:       true,
					wantExactBytes: true,
				},
			}
			for _, tc := range positiveCases {
				t.Run(tc.name, func(t *testing.T) {
					mock := &dnsAnsweringSSH{
						mockXraySSHClient: newMockXraySSHClient(),
						replies:           identityDNSReplies(domain, expanded, exactIP, decoyIP, true),
					}
					server, dialed, err := installWithDeploymentDNS(t, nextID(), tc.retained, tc.params(profile), mock, routes, rootCAs)
					if err != nil {
						t.Fatalf("Install: %v", err)
					}
					if n := mock.uploadCount(); n != 1 {
						t.Fatalf("uploads = %d, want the single admitted configuration upload", n)
					}
					// The modern_pq profile spends one extra bounded probe on the
					// same admitted endpoint; every dial must still target exactly
					// the proved endpoint.
					if got := uniqueSorted(dialed()); strings.Join(got, ",") != exactIP+":443" {
						t.Fatalf("dialed = %q, want only the exact proved endpoint %s:443", dialed(), exactIP)
					}
					if len(dialed()) > 2 {
						t.Fatalf("dialed %d times, want at most two bounded probes of the proved endpoint", len(dialed()))
					}
					assertOnlyAbsoluteIdentityQueries(t, mock.issuedDNSCommands(), domain, expanded)
					uploaded := assertUploadedAbsoluteDestination(t, mock, domain)
					if uploaded.Inbounds[0].Port != tc.wantPort {
						t.Fatalf("uploaded primary port = %d, want %d", uploaded.Inbounds[0].Port, tc.wantPort)
					}
					if uploaded.Inbounds[1].Port != managedCompanionPort {
						t.Fatalf("uploaded companion port = %d, want %d", uploaded.Inbounds[1].Port, managedCompanionPort)
					}
					meta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
					if meta["server_name"] != domain || meta["port"] != tc.wantPort {
						t.Fatalf("durable metadata = %v, want server_name %q and port %d", meta, domain, tc.wantPort)
					}
					if tc.fresh {
						primaryReality := uploaded.Inbounds[0].StreamSettings.RealitySettings
						companionReality := uploaded.Inbounds[1].StreamSettings.RealitySettings
						if primaryReality.PrivateKey == "" || primaryReality.PrivateKey != companionReality.PrivateKey {
							t.Fatal("fresh install did not use one REALITY key for both listeners")
						}
						if len(uploaded.Inbounds[0].Settings.Clients) != 0 {
							t.Fatalf("fresh install clients = %+v, want none", uploaded.Inbounds[0].Settings.Clients)
						}
					} else {
						seedParsed := mustParseXrayConfig(t, tc.retained)
						assertManagedIdentityPreserved(t, seedParsed, uploaded)
						for i := range seedParsed.Inbounds {
							if tc.wantNoOp {
								gotSNI := uploaded.Inbounds[i].StreamSettings.RealitySettings.ServerNames
								wantSNI := seedParsed.Inbounds[i].StreamSettings.RealitySettings.ServerNames
								if !equalStringSlices(gotSNI, wantSNI) {
									t.Fatalf("no-op inbound %d serverNames = %v, want preserved %v", i, gotSNI, wantSNI)
								}
							}
						}
						if tc.wantExactBytes {
							if !bytes.Equal(mock.files[XrayConfigPath], tc.retained) {
								t.Fatal("no-op install with an already-absolute destination rewrote the retained bytes")
							}
						} else if bytes.Equal(mock.files[XrayConfigPath], tc.retained) {
							t.Fatal("install with a changed managed input kept the retained bytes")
						}
						if strings.Contains(string(mock.files[XrayConfigPath]), `"dest": "`+domain+`"`) {
							t.Fatal("uploaded bytes carry the bare relative destination")
						}
					}
				})
			}

			refusalCases := []refusalCase{
				{name: "fresh install refuses a suffix-only answer with zero upload", params: freshParams},
				{
					name:     "managed retarget refuses a suffix-only answer with zero upload",
					retained: retainedConfig(oldSNI, oldSNI+":443"),
					params:   retargetParams,
				},
				{
					name:     "existing managed no-op refuses a suffix-only answer with zero upload",
					retained: retainedConfig(domain, domain+":443"),
					params:   noOpParams,
				},
			}
			for _, tc := range refusalCases {
				t.Run(tc.name, func(t *testing.T) {
					mock := &dnsAnsweringSSH{
						mockXraySSHClient: newMockXraySSHClient(),
						replies:           identityDNSReplies(domain, expanded, exactIP, decoyIP, false),
					}
					server, dialed, err := installWithDeploymentDNS(t, nextID(), tc.retained, tc.params(profile), mock, routes, rootCAs)
					if !errors.Is(err, ErrTargetRevalidation) {
						t.Fatalf("error = %v, want ErrTargetRevalidation for a suffix-only answer", err)
					}
					if n := mock.uploadCount(); n != 0 {
						t.Fatalf("uploads = %d, want zero uploads for a refused target identity", n)
					}
					if got := len(dialed()); got != 0 {
						t.Fatalf("dialed %v, want no dial for a suffix-only answer", dialed())
					}
					assertOnlyAbsoluteIdentityQueries(t, mock.issuedDNSCommands(), domain, expanded)
					if tc.retained != nil {
						if !bytes.Equal(mock.files[XrayConfigPath], tc.retained) {
							t.Fatal("refusal changed the retained configuration bytes")
						}
					} else if _, ok := mock.files[XrayConfigPath]; ok {
						t.Fatal("fresh refusal wrote a configuration")
					}
					meta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
					if meta["server_name"] != "example.com" || meta["port"] != 8443 {
						t.Fatalf("refusal changed durable metadata: %v", meta)
					}
				})
			}
		})
	}
}

// TestPlanFromManagedBytesRefusesRelativeDestination proves the install plan
// fails closed before any proof or upload when the parsed managed bytes still
// carry a relative destination that is not the absolute identity it proves.
func TestPlanFromManagedBytesRefusesRelativeDestination(t *testing.T) {
	const domain = "relative-plan.example.net"
	key, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	cfg, err := RenderXrayConfig(8443, managedCompanionPort, domain, domain+":443", key, []string{"0123456789abcdef"}, []XrayClient{})
	if err != nil {
		t.Fatalf("RenderXrayConfig: %v", err)
	}
	_, err = planFromManagedBytes(cfg, cfg, "")
	if !errors.Is(err, ErrTargetRevalidation) {
		t.Fatalf("planFromManagedBytes error = %v, want ErrTargetRevalidation for a relative destination", err)
	}
	for _, want := range []string{domain + ":443", domain + ".:443", "managed listener 0"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want it to name %q", err.Error(), want)
		}
	}
}
