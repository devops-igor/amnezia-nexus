package xray

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// startSNIRecordingTLSServer starts a TLS 1.3 endpoint that records every SNI
// a probe presents, so the regression can assert the probe measured the same
// hostname the uploaded configuration serves.
func startSNIRecordingTLSServer(t *testing.T, cert tls.Certificate) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var names []string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			names = append(names, hello.ServerName)
			mu.Unlock()
			return &cert, nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), names...)
	}
}

func admissionDNSReplies(target string, resolved []string) map[string]dnsReply {
	var aRecords, aaaaRecords []string
	for _, ip := range resolved {
		if strings.Contains(ip, ":") {
			aaaaRecords = append(aaaaRecords, surfaceDNSRecord(target, "AAAA", ip))
		} else {
			aRecords = append(aRecords, surfaceDNSRecord(target, "A", ip))
		}
	}
	var aaaaAuthority []string
	if len(aaaaRecords) == 0 {
		aaaaAuthority = []string{surfaceDNSSOA(target)}
	}
	return deploymentDNSReplies(target,
		surfaceHostVerboseReply(target, "A", "NOERROR", aRecords, nil), 0,
		surfaceHostVerboseReply(target, "AAAA", "NOERROR", aaaaRecords, aaaaAuthority), 0)
}

// TestXrayInstall_ManagedTemplateAdmission is the narrowed offline Install
// regression: one table drives the real Install admission under the server
// lock, the real deployment-host scanner against controlled DNS/TLS, and a
// counted replacement-config sink. Managed retarget and fresh installs probe
// the selected SNI at every fixture address and upload exactly the checked
// bytes once; custom retained configs, framing, confdir inputs and retained
// dialect fields are refused with zero uploads and unchanged bytes.
func TestXrayInstall_ManagedTemplateAdmission(t *testing.T) {
	const freshTarget = "fresh-target.example.net"
	const oldSNI = "old-managed.example.net"
	const newSNI = "new-managed.example.net"

	seedKey, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	seedShortIDs := []string{"0123456789abcdef", "aabb"}
	seedClients := []XrayClient{
		{ID: "11111111-2222-4333-8444-555555555555", Flow: "xtls-rprx-vision", Email: "alice"},
	}
	seedBase, err := RenderXrayConfig(8443, managedCompanionPort, oldSNI, oldSNI+":443", seedKey, seedShortIDs, seedClients)
	if err != nil {
		t.Fatalf("RenderXrayConfig(seed): %v", err)
	}
	wantRetarget, err := RenderXrayConfig(8444, managedCompanionPort, newSNI, newSNI+".:443", seedKey, seedShortIDs, seedClients)
	if err != nil {
		t.Fatalf("RenderXrayConfig(want retarget): %v", err)
	}

	retargetParams := func(target string) map[string]any {
		return map[string]any{
			"port": 8444,
			"vless_options": &models.VLESSInstallOptions{
				Port:         "8444",
				ServerName:   target,
				Flow:         "xtls-rprx-vision",
				ScanEvidence: compatibleTargetEvidence(target, []string{"11.0.0.9", "2606:4700::20"}),
			},
		}
	}

	mutateSeed := func(mutate func(doc map[string]any)) []byte {
		return mutateConfigJSON(t, seedBase, mutate)
	}
	addAlias := mutateSeed(func(doc map[string]any) {
		realities := inboundRealityMaps(t, doc)
		realities[1]["serverNames"] = []any{oldSNI, "retained-alias.example.net"}
	})
	addProxyFraming := mutateSeed(func(doc map[string]any) {
		inbounds := doc["inbounds"].([]any)
		companion := inbounds[1].(map[string]any)
		stream := companion["streamSettings"].(map[string]any)
		stream["tcpSettings"] = map[string]any{"acceptProxyProtocol": true}
	})
	addOriginFraming := mutateSeed(func(doc map[string]any) {
		realities := inboundRealityMaps(t, doc)
		realities[0]["xver"] = 1
	})
	addLegacyType := mutateSeed(func(doc map[string]any) {
		realities := inboundRealityMaps(t, doc)
		realities[1]["type"] = "tcp6"
	})
	addUnknownTopLevel := mutateSeed(func(doc map[string]any) {
		doc["routing"] = map[string]any{"rules": []any{}}
	})
	addExtraListener := mutateSeed(func(doc map[string]any) {
		inbounds := doc["inbounds"].([]any)
		doc["inbounds"] = append(inbounds, inbounds[0])
	})
	duplicateField := bytes.Replace(seedBase,
		[]byte(`"show": false`),
		[]byte(`"show": false, "show": true`), 1)
	if bytes.Equal(duplicateField, seedBase) {
		t.Fatal("fixture could not inject a duplicate field")
	}

	type admissionCase struct {
		name         string
		seed         []byte
		extraFiles   map[string][]byte
		params       map[string]any
		target       string
		resolved     []string
		wantAccept   bool
		fresh        bool
		wantImage    string
		wantUploaded []byte
		wantDialed   []string
		wantErrParts []string
	}
	resolved := []string{"11.0.0.9", "2606:4700::20"}
	freshParams := retargetParams(freshTarget)
	freshParams["engine_profile"] = "modern_pq"
	cases := []admissionCase{
		{
			name:   "fresh install probes every resolved address and uploads one managed config",
			params: freshParams,
			target: freshTarget, resolved: resolved,
			wantAccept: true, fresh: true,
			wantImage:    XrayModernPQImage,
			wantUploaded: nil, // exact bytes carry a generated identity; checked structurally
			wantDialed:   []string{"11.0.0.9:443", "[2606:4700::20]:443"},
		},
		{
			name:   "managed two-listener retarget probes every address and uploads the exact checked bytes",
			seed:   seedBase,
			params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantAccept:   true,
			wantImage:    XrayLegacyImage,
			wantUploaded: wantRetarget,
			wantDialed:   []string{"11.0.0.9:443", "[2606:4700::20]:443"},
		},
		{
			name: "retained custom config with an extra alias is refused",
			seed: addAlias, params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"serverNames", "exactly one SNI"},
		},
		{
			name: "retained listener with PROXY framing is refused",
			seed: addProxyFraming, params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"inbounds[1].streamSettings.tcpSettings", "managed template"},
		},
		{
			name: "retained listener with origin PROXY framing is refused",
			seed: addOriginFraming, params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"xver", "unframed origin"},
		},
		{
			name: "modern confdir extra config file is refused",
			seed: seedBase,
			extraFiles: map[string][]byte{
				XrayConfigDir + "/extra.json": []byte(`{"log":{"loglevel":"none"}}`),
			},
			params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"extra.json", "active config input"},
		},
		{
			name: "explicitly retained legacy type tcp6 shape is refused",
			seed: addLegacyType, params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"realitySettings.type", "managed template"},
		},
		{
			name: "unknown top-level retained field is refused",
			seed: addUnknownTopLevel, params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"configuration.routing", "managed template"},
		},
		{
			name: "extra listener is refused",
			seed: addExtraListener, params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"inbounds has 3 listeners", "high-port companion"},
		},
		{
			name: "duplicate retained field is refused",
			seed: duplicateField, params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"more than once", `"show"`},
		},
		{
			name: "empty retained config is refused",
			seed: []byte{}, params: retargetParams(newSNI),
			target: newSNI, resolved: resolved,
			wantErrParts: []string{"empty or unreadable"},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := tc.target
			resolvedIPs := tc.resolved
			mockSSH := &dnsAnsweringSSH{
				mockXraySSHClient: newMockXraySSHClient(),
				replies:           admissionDNSReplies(target, resolvedIPs),
			}
			if tc.seed != nil {
				mockSSH.files[XrayConfigPath] = append([]byte(nil), tc.seed...)
			}
			for path, content := range tc.extraFiles {
				mockSSH.files[path] = append([]byte(nil), content...)
			}

			cert, rootCAs := revalidationTestCertificate(t, target)
			dialAddr, sniSeen := startSNIRecordingTLSServer(t, cert)
			routes := make(map[string]string, len(resolvedIPs))
			for _, ip := range resolvedIPs {
				routes[ip] = dialAddr
			}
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
				ID:   int64(3000 + i),
				Host: "198.51.100.5",
				Protocols: map[string]any{
					models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": oldSNI, "flow": "xtls-rprx-vision"},
				},
			}

			err := mgr.Install(context.Background(), server, tc.params)

			if !tc.wantAccept {
				if !errors.Is(err, ErrTargetRevalidation) {
					t.Fatalf("error = %v, want ErrTargetRevalidation refusal", err)
				}
				for _, want := range append([]string{
					"unsupported retained Xray configuration",
					"Nothing was changed",
					"Keep the existing service",
					"recreate the target as a managed",
					"another hostname cannot bypass",
				}, tc.wantErrParts...) {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("error = %q, want it to name %q", err.Error(), want)
					}
				}
				if n := mockSSH.uploadCount(); n != 0 {
					t.Fatalf("uploads = %d, want no replacement configuration upload", n)
				}
				if tc.seed != nil && !bytes.Equal(mockSSH.files[XrayConfigPath], tc.seed) {
					t.Fatal("refusal changed the retained configuration bytes")
				}
				for path, want := range tc.extraFiles {
					if !bytes.Equal(mockSSH.files[path], want) {
						t.Fatalf("refusal changed config input %s", path)
					}
				}
				if got := len(dialed()); got != 0 {
					t.Fatalf("dialed %v, want no probe of an unadmitted configuration", dialed())
				}
				if cmds := mockSSH.issuedDNSCommands(); len(cmds) != 0 {
					t.Fatalf("DNS commands = %v, want none for an unadmitted configuration", cmds)
				}
				if got := sniSeen(); len(got) != 0 {
					t.Fatalf("TLS SNI observed %v, want no probe", got)
				}
				for _, cmd := range mockSSH.commands {
					for _, forbidden := range []string{"mkdir -p", "docker run", "docker stop", "docker rename", "docker pull"} {
						if strings.Contains(cmd, forbidden) {
							t.Fatalf("refusal mutated the host: found %q in %q", forbidden, cmd)
						}
					}
				}
				protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
				if protoMeta["server_name"] != oldSNI || protoMeta["port"] != 8443 {
					t.Fatalf("refusal changed durable metadata: %v", protoMeta)
				}
				return
			}

			if err != nil {
				t.Fatalf("Install: %v", err)
			}
			if n := mockSSH.uploadCount(); n != 1 {
				t.Fatalf("uploads = %d, want the single checked configuration upload", n)
			}
			var dockerRun string
			for _, cmd := range mockSSH.commands {
				if strings.Contains(cmd, "docker run") {
					dockerRun = cmd
				}
			}
			if dockerRun == "" {
				t.Fatal("docker run command was not recorded")
			}
			if !strings.Contains(dockerRun, tc.wantImage) {
				t.Fatalf("docker run did not launch the selected pinned image %s:\n%s", tc.wantImage, dockerRun)
			}
			if !strings.Contains(dockerRun, "-config ") || !strings.Contains(dockerRun, containerXrayConfigPath) {
				t.Fatalf("docker run did not pass the single explicit config file:\n%s", dockerRun)
			}
			for _, implicit := range []string{"-confdir", "XRAY_LOCATION_CONFDIR", "XRAY_LOCATION_CONFIG", " -e "} {
				if strings.Contains(dockerRun, implicit) {
					t.Fatalf("docker run carried an implicit config input %q:\n%s", implicit, dockerRun)
				}
			}
			uploaded, ok := mockSSH.files[XrayConfigPath]
			if !ok {
				t.Fatal("config was not uploaded")
			}
			parsed, err := ParseXrayConfig(uploaded)
			if err != nil {
				t.Fatalf("ParseXrayConfig(uploaded): %v", err)
			}
			managed, err := parseManagedTemplate(uploaded)
			if err != nil {
				t.Fatalf("uploaded bytes are not the admitted managed template: %v", err)
			}
			if len(managed.Inbounds) != 2 {
				t.Fatalf("uploaded listeners = %d, want the managed pair", len(managed.Inbounds))
			}
			wantPort := 8444
			if tc.fresh {
				wantPort = 8444
			}
			if parsed.Inbounds[0].Port != wantPort {
				t.Fatalf("uploaded primary port = %d, want %d", parsed.Inbounds[0].Port, wantPort)
			}
			if parsed.Inbounds[1].Port != managedCompanionPort {
				t.Fatalf("uploaded companion port = %d, want %d", parsed.Inbounds[1].Port, managedCompanionPort)
			}
			for inboundIdx, inbound := range parsed.Inbounds {
				reality := inbound.StreamSettings.RealitySettings
				if len(reality.ServerNames) != 1 || reality.ServerNames[0] != target {
					t.Fatalf("uploaded inbound %d serverNames = %v, want [%s]", inboundIdx, reality.ServerNames, target)
				}
				if reality.Dest != target+".:443" {
					t.Fatalf("uploaded inbound %d dest = %q, want absolute identity %q", inboundIdx, reality.Dest, target+".:443")
				}
				if reality.Xver != 0 {
					t.Fatalf("uploaded inbound %d xver = %d, want unframed origin 0", inboundIdx, reality.Xver)
				}
				if reality.Type != "" {
					t.Fatalf("uploaded inbound %d type = %q, want unset managed tcp", inboundIdx, reality.Type)
				}
				if len(reality.Target) != 0 {
					t.Fatalf("uploaded inbound %d target = %s, want absent", inboundIdx, string(reality.Target))
				}
			}
			if tc.wantUploaded != nil && !bytes.Equal(uploaded, tc.wantUploaded) {
				t.Fatalf("uploaded configuration differs from the checked managed bytes\n got: %s\nwant: %s", uploaded, tc.wantUploaded)
			}
			gotDialed := append([]string(nil), dialed()...)
			sort.Strings(gotDialed)
			wantDialed := append([]string(nil), tc.wantDialed...)
			sort.Strings(wantDialed)
			if got := uniqueSorted(gotDialed); strings.Join(got, ",") != strings.Join(wantDialed, ",") {
				t.Fatalf("dialed = %v, want every fixture address probed at :443 and nothing else (%v)", gotDialed, wantDialed)
			}
			// The modern_pq profile adds one bounded hybrid-hello probe per
			// address; no address is dialed more than twice.
			if len(gotDialed) > 2*len(wantDialed) {
				t.Fatalf("dialed %d times for %d fixture addresses, want at most two bounded probes per address", len(gotDialed), len(wantDialed))
			}
			seen := sniSeen()
			if len(seen) < len(resolvedIPs) {
				t.Fatalf("TLS SNI observations = %v, want at least one probe per fixture address (%d)", seen, len(resolvedIPs))
			}
			for _, name := range seen {
				if name != target {
					t.Fatalf("TLS SNI observed %q, want the selected target %q", name, target)
				}
			}
			if tc.fresh {
				// A fresh install generates one identity for both listeners.
				primaryReality := parsed.Inbounds[0].StreamSettings.RealitySettings
				companionReality := parsed.Inbounds[1].StreamSettings.RealitySettings
				if primaryReality.PrivateKey == "" || primaryReality.PrivateKey != companionReality.PrivateKey {
					t.Fatal("fresh install did not generate one shared REALITY key for both listeners")
				}
				if len(primaryReality.ShortIDs) == 0 || !equalStringSlices(primaryReality.ShortIDs, companionReality.ShortIDs) {
					t.Fatalf("fresh install short IDs differ between listeners: %v vs %v", primaryReality.ShortIDs, companionReality.ShortIDs)
				}
				return
			}
			// A managed retarget preserves both listeners' clients, keys and
			// short IDs from the admitted incumbent.
			seedParsed := mustParseXrayConfig(t, tc.seed)
			for inboundIdx := range parsed.Inbounds {
				gotReality := parsed.Inbounds[inboundIdx].StreamSettings.RealitySettings
				wantReality := seedParsed.Inbounds[inboundIdx].StreamSettings.RealitySettings
				if gotReality.PrivateKey != wantReality.PrivateKey {
					t.Fatalf("inbound %d private key was not preserved", inboundIdx)
				}
				if !equalStringSlices(gotReality.ShortIDs, wantReality.ShortIDs) {
					t.Fatalf("inbound %d short IDs = %v, want preserved %v", inboundIdx, gotReality.ShortIDs, wantReality.ShortIDs)
				}
				gotClients := parsed.Inbounds[inboundIdx].Settings.Clients
				wantClients := seedParsed.Inbounds[inboundIdx].Settings.Clients
				if len(gotClients) != len(wantClients) {
					t.Fatalf("inbound %d clients = %+v, want preserved %+v", inboundIdx, gotClients, wantClients)
				}
				for j := range gotClients {
					if gotClients[j] != wantClients[j] {
						t.Fatalf("inbound %d client %d = %+v, want preserved %+v", inboundIdx, j, gotClients[j], wantClients[j])
					}
				}
			}
			protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
			if protoMeta["server_name"] != target || protoMeta["port"] != wantPort || protoMeta["flow"] != "xtls-rprx-vision" {
				t.Fatalf("durable metadata = %v, want the selected target, port and flow", protoMeta)
			}
		})
	}
}
