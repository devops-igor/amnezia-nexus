package xray

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// retainedTwoInboundRealityConfig renders a retained configuration whose
// primary REALITY inbound is the managed one and whose second, high-port
// REALITY inbound carries its own realitySettings exactly as written.
func retainedTwoInboundRealityConfig(
	t *testing.T,
	secondServerNames []string,
	secondDest string,
	secondTarget any,
	hasSecondTarget bool,
) []byte {
	t.Helper()
	inbound := func(port int, names []string, dest string, target any, withTarget bool) map[string]any {
		var extra map[string]any
		if withTarget {
			extra = map[string]any{"target": target}
		}
		raw := retainedRealityConfigWith(t, names, dest, extra)
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal retained inbound: %v", err)
		}
		in := doc["inbounds"].([]any)[0].(map[string]any)
		in["port"] = port
		return in
	}
	const sni = "switch-primary.example.net"
	doc := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{
			inbound(8443, []string{sni}, sni+":443", nil, false),
			inbound(54321, secondServerNames, secondDest, secondTarget, hasSecondTarget),
		},
		"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal retained config: %v", err)
	}
	return raw
}

// TestXrayInstall_EngineSwitchValidatesEveryRetainedRealityListener proves the
// preflight derives the effective endpoint of both rendered REALITY inbounds
// under the selected engine. The same retained bytes are refused by the modern
// engine when the secondary listener's target overrides its dest and applied
// by the legacy engine, which dials only dest; a matched modern secondary
// listener installs. Every refusal proves zero uploads and an untouched
// incumbent.
func TestXrayInstall_EngineSwitchValidatesEveryRetainedRealityListener(t *testing.T) {
	const sni = "switch-primary.example.net"
	const alternate = "alternate.example.org:443"
	dnsReplies := func(target string) map[string]dnsReply {
		return deploymentDNSReplies(target,
			surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
			surfaceHostVerboseReply(target, "AAAA", "NOERROR", nil, []string{surfaceDNSSOA(target)}), 0)
	}
	positive := func(t *testing.T, retained []byte, profile string) (*dnsAnsweringSSH, []string) {
		t.Helper()
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dnsReplies(sni)}
		cert, rootCAs := revalidationTestCertificate(t, sni)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 1001, retained,
			map[string]any{"port": 8444, "engine_profile": profile},
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (matched secondary listener, %s): %v", profile, err)
		}
		return mockSSH, dialed()
	}

	t.Run("modern refuses a secondary listener whose target differs", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{sni}, sni+":443", alternate, true)
		mockSSH, server, calls, err := installWithRetainedConfig(t, 1000, retained,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"})
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for the secondary target", err)
		}
		for _, want := range []string{alternate, sni, "inbound 1"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before any target lookup", *calls)
		}
		if cmds := mockSSH.issuedDNSCommands(); len(cmds) != 0 {
			t.Fatalf("DNS commands = %v, want none before the refusal", cmds)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("legacy applies the same retained bytes from dest on both listeners", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{sni}, sni+":443", alternate, true)
		mockSSH, dialed := positive(t, retained, "legacy")
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		if got := strings.Join(dialed, ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved legacy dest endpoint", got)
		}
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		if got := string(parsed.Inbounds[1].StreamSettings.RealitySettings.Target); !strings.Contains(got, "alternate.example.org") {
			t.Fatalf("secondary target = %q, want the retained override kept untouched", got)
		}
	})

	t.Run("modern accepts a matched secondary listener", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{sni}, sni+":443", sni+":443", true)
		mockSSH, dialed := positive(t, retained, "modern_pq")
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		if got := strings.Join(dialed, ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved matched endpoint", got)
		}
		assertRetainedTargetInbound(t, mockSSH.files[XrayConfigPath], 1, sni+":443")
	})

	t.Run("modern refuses a secondary listener with explicit null target", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{sni}, sni+":443", nil, true)
		mockSSH, server, calls, err := installWithRetainedConfig(t, 1002, retained,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"})
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a secondary null target", err)
		}
		for _, want := range []string{"localhost:0", sni} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before any target lookup", *calls)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("legacy refuses a secondary listener whose dest differs", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{sni}, alternate, sni+":443", true)
		mockSSH, server, calls, err := installWithRetainedConfig(t, 1003, retained,
			map[string]any{"port": 8444, "engine_profile": "legacy"})
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for the secondary dest", err)
		}
		for _, want := range []string{alternate, sni} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before any target lookup", *calls)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("modern refuses a secondary listener presenting a different SNI", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{"other.example.net"}, sni+":443", nil, false)
		mockSSH, server, calls, err := installWithRetainedConfig(t, 1004, retained,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"})
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for the secondary SNI", err)
		}
		for _, want := range []string{"other.example.net", sni, "inbound 1"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before any target lookup", *calls)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})
}

// realityInboundDoc renders one inbound map with a REALITY stream whose
// realitySettings carry the given fields exactly, for updateExistingConfig
// unit fixtures.
func realityInboundDoc(port int, security string, serverNames []string, dest string, target any, hasTarget bool) map[string]any {
	reality := map[string]any{
		"show":        false,
		"serverNames": serverNames,
		"dest":        dest,
	}
	if hasTarget {
		reality["target"] = target
	}
	return map[string]any{
		"port":     port,
		"protocol": "vless",
		"settings": map[string]any{"clients": []any{}, "decryption": "none"},
		"streamSettings": map[string]any{
			"network":         "tcp",
			"security":        security,
			"realitySettings": reality,
		},
	}
}

// TestUpdateExistingConfigSNIChangeMirrorsRealityListeners proves an explicit
// SNI change follows every rendered REALITY listener that mirrored the managed
// inbound's old server name and dest, leaves everything else exactly as
// written (including a retained modern target), and does nothing when the
// managed inbound named no server.
func TestUpdateExistingConfigSNIChangeMirrorsRealityListeners(t *testing.T) {
	const oldSNI = "old.example.net"
	const newSNI = "new.example.net"
	marshal := func(inbounds ...any) []byte {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"inbounds": inbounds, "outbounds": []any{}})
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		return raw
	}
	realityOf := func(t *testing.T, raw []byte, index int) map[string]any {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal updated config: %v", err)
		}
		return doc["inbounds"].([]any)[index].(map[string]any)["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	}

	t.Run("mirrored REALITY listener follows and other listeners are untouched", func(t *testing.T) {
		raw := marshal(
			realityInboundDoc(8443, "reality", []string{oldSNI}, oldSNI+":443", nil, false),
			realityInboundDoc(54321, "reality", []string{oldSNI}, oldSNI+":443", newSNI+":443", true),
			realityInboundDoc(8081, "none", []string{oldSNI}, oldSNI+":443", nil, false),
			map[string]any{"port": 8080, "protocol": "freedom"},
		)
		updated, err := updateExistingConfig(raw, 8444, newSNI, newSNI+":443", "", false, true, false)
		if err != nil {
			t.Fatalf("updateExistingConfig: %v", err)
		}
		primary := realityOf(t, updated, 0)
		secondary := realityOf(t, updated, 1)
		for _, rs := range []map[string]any{primary, secondary} {
			names, _ := rs["serverNames"].([]any)
			if len(names) != 1 || names[0] != newSNI {
				t.Fatalf("serverNames = %v, want [%s]", names, newSNI)
			}
			if rs["dest"] != newSNI+":443" {
				t.Fatalf("dest = %v, want %q", rs["dest"], newSNI+":443")
			}
		}
		if secondary["target"] != newSNI+":443" {
			t.Fatalf("retained target = %v, want it kept as written", secondary["target"])
		}
		other := realityOf(t, updated, 2)
		if other["dest"] != oldSNI+":443" {
			t.Fatalf("non-REALITY inbound dest = %v, want it untouched", other["dest"])
		}
	})

	t.Run("listener that mirrored only one field stays as written", func(t *testing.T) {
		raw := marshal(
			realityInboundDoc(8443, "reality", []string{oldSNI}, oldSNI+":443", nil, false),
			realityInboundDoc(54321, "reality", []string{oldSNI}, "other.example.net:443", nil, false),
		)
		updated, err := updateExistingConfig(raw, 8444, newSNI, newSNI+":443", "", false, true, false)
		if err != nil {
			t.Fatalf("updateExistingConfig: %v", err)
		}
		secondary := realityOf(t, updated, 1)
		if secondary["dest"] != "other.example.net:443" {
			t.Fatalf("secondary dest = %v, want the retained destination untouched", secondary["dest"])
		}
	})

	t.Run("managed inbound without a server name leaves other listeners untouched", func(t *testing.T) {
		raw := marshal(
			realityInboundDoc(8443, "reality", []string{}, oldSNI+":443", nil, false),
			realityInboundDoc(54321, "reality", []string{oldSNI}, oldSNI+":443", nil, false),
		)
		updated, err := updateExistingConfig(raw, 8444, newSNI, newSNI+":443", "", false, true, false)
		if err != nil {
			t.Fatalf("updateExistingConfig: %v", err)
		}
		secondary := realityOf(t, updated, 1)
		if secondary["dest"] != oldSNI+":443" {
			t.Fatalf("secondary dest = %v, want the retained destination untouched", secondary["dest"])
		}
	})
}

// assertRetainedTargetInbound proves an inbound's modern realitySettings.target
// was kept as written and not silently rewritten by the repair.
func assertRetainedTargetInbound(t *testing.T, cfgBytes []byte, inbound int, want string) {
	t.Helper()
	parsed := mustParseXrayConfig(t, cfgBytes)
	raw := parsed.Inbounds[inbound].StreamSettings.RealitySettings.Target
	if len(raw) == 0 {
		t.Fatalf("retained realitySettings.target of inbound %d is absent; want it kept as written", inbound)
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal retained target of inbound %d %s: %v", inbound, string(raw), err)
	}
	if got != want {
		t.Fatalf("retained target of inbound %d = %q, want %q", inbound, got, want)
	}
}

// TestRealityDialDestinationFollowsSelectedBuilderSemantics pins the engine
// field semantics the applied-config derivation relies on: target presence
// including explicit null, bare port numbers, unix paths and dial types.
func TestRealityDialDestinationFollowsSelectedBuilderSemantics(t *testing.T) {
	tests := []struct {
		name    string
		reality XrayRealitySettings
		profile EngineProfile
		want    string
		wantErr string
	}{
		{
			name:    "legacy reads dest",
			reality: XrayRealitySettings{Dest: "dest.example.net:443"},
			profile: EngineProfileLegacy,
			want:    "dest.example.net:443",
		},
		{
			name:    "legacy empty dest refuses",
			reality: XrayRealitySettings{},
			profile: EngineProfileLegacy,
			wantErr: `empty "dest"`,
		},
		{
			name:    "legacy ignores a retained target",
			reality: XrayRealitySettings{Target: json.RawMessage(`"orig.example.net:443"`), Dest: "dest.example.net:443"},
			profile: EngineProfileLegacy,
			want:    "dest.example.net:443",
		},
		{
			name:    "modern target string wins over dest",
			reality: XrayRealitySettings{Target: json.RawMessage(`"tls.example.net:8443"`), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			want:    "tls.example.net:8443",
		},
		{
			name:    "modern explicit null compiles to localhost port zero",
			reality: XrayRealitySettings{Target: json.RawMessage("null"), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			want:    "localhost:0",
		},
		{
			name:    "modern bare port target compiles to localhost",
			reality: XrayRealitySettings{Target: json.RawMessage("8443"), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			want:    "localhost:8443",
		},
		{
			name:    "modern quoted port target compiles to localhost",
			reality: XrayRealitySettings{Target: json.RawMessage(`"8443"`), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			want:    "localhost:8443",
		},
		{
			name:    "modern omitted target reads dest",
			reality: XrayRealitySettings{Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			want:    "dest.example.net:443",
		},
		{
			name:    "modern empty target string refuses",
			reality: XrayRealitySettings{Target: json.RawMessage(`""`), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			wantErr: "not a destination",
		},
		{
			name:    "modern object target refuses",
			reality: XrayRealitySettings{Target: json.RawMessage(`{"host":"x"}`), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			wantErr: "not a destination",
		},
		{
			name:    "modern neither target nor dest refuses",
			reality: XrayRealitySettings{},
			profile: EngineProfileModernPQ,
			wantErr: `neither "target" nor "dest"`,
		},
		{
			name:    "modern unix path target refuses",
			reality: XrayRealitySettings{Target: json.RawMessage(`"/tmp/reality.sock"`), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			wantErr: "over tcp",
		},
		{
			name:    "modern abstract socket target refuses",
			reality: XrayRealitySettings{Target: json.RawMessage(`"@reality"`), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			wantErr: "over tcp",
		},
		{
			name:    "modern non host:port target refuses",
			reality: XrayRealitySettings{Target: json.RawMessage(`"notahost"`), Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			wantErr: "not a destination",
		},
		{
			name:    "modern explicit unix dial type refuses",
			reality: XrayRealitySettings{Target: json.RawMessage(`"tls.example.net:443"`), Type: "unix", Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			wantErr: `"unix" cannot be verified`,
		},
		{
			name:    "modern explicit tcp dial type keeps the destination",
			reality: XrayRealitySettings{Target: json.RawMessage(`"tls.example.net:443"`), Type: "tcp", Dest: "dest.example.net:443"},
			profile: EngineProfileModernPQ,
			want:    "tls.example.net:443",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := realityDialDestination(tt.reality, tt.profile)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to name %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("realityDialDestination: %v", err)
			}
			if got != tt.want {
				t.Fatalf("destination = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestAppliedRealityEndpointsRefuseUnprovableListeners pins the derivation and
// validation boundary: no inbound, no REALITY inbound, a non-first managed
// inbound, a missing server name and a non-hostname primary target all refuse.
func TestAppliedRealityEndpointsRefuseUnprovableListeners(t *testing.T) {
	t.Run("no inbound refuses", func(t *testing.T) {
		if _, err := appliedRealityListeners(&XrayConfig{}, EngineProfileLegacy); !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation", err)
		}
	})

	t.Run("no REALITY inbound refuses", func(t *testing.T) {
		cfg := &XrayConfig{Inbounds: []XrayInbound{{Port: 443, StreamSettings: XrayStreamSettings{Security: "tls"}}}}
		if _, err := appliedRealityListeners(cfg, EngineProfileLegacy); err == nil || !strings.Contains(err.Error(), "no REALITY inbound") {
			t.Fatalf("error = %v, want a no-REALITY refusal", err)
		}
	})

	t.Run("non-first managed REALITY inbound refuses", func(t *testing.T) {
		cfg := &XrayConfig{Inbounds: []XrayInbound{
			{Port: 80, StreamSettings: XrayStreamSettings{Security: "none"}},
			{Port: 443, StreamSettings: XrayStreamSettings{Security: "reality", RealitySettings: XrayRealitySettings{Dest: "a.example.net:443", ServerNames: []string{"a.example.net"}}}},
		}}
		if _, err := appliedRealityListeners(cfg, EngineProfileLegacy); err == nil || !strings.Contains(err.Error(), "first inbound is not a REALITY listener") {
			t.Fatalf("error = %v, want a first-inbound refusal", err)
		}
	})

	t.Run("primary without server name refuses", func(t *testing.T) {
		listeners, err := appliedRealityListeners(&XrayConfig{Inbounds: []XrayInbound{
			{StreamSettings: XrayStreamSettings{Security: "reality", RealitySettings: XrayRealitySettings{Dest: "a.example.net:443"}}},
		}}, EngineProfileLegacy)
		if err != nil {
			t.Fatalf("appliedRealityListeners: %v", err)
		}
		if _, err := validateAppliedRealityEndpoints(listeners); err == nil || !strings.Contains(err.Error(), "no server_name") {
			t.Fatalf("error = %v, want a missing server_name refusal", err)
		}
	})

	t.Run("dot-only primary server name refuses", func(t *testing.T) {
		listeners := []appliedRealityListener{{serverName: ".", dest: "a.example.net:443"}}
		if _, err := validateAppliedRealityEndpoints(listeners); err == nil || !strings.Contains(err.Error(), "no target hostname") {
			t.Fatalf("error = %v, want a target-hostname refusal", err)
		}
	})

	t.Run("secondary without server name refuses", func(t *testing.T) {
		listeners := []appliedRealityListener{
			{serverName: "a.example.net", dest: "a.example.net:443"},
			{inbound: 1, serverName: "", dest: "a.example.net:443"},
		}
		if _, err := validateAppliedRealityEndpoints(listeners); err == nil || !strings.Contains(err.Error(), "inbound 1 names no server_name") {
			t.Fatalf("error = %v, want a secondary server_name refusal", err)
		}
	})

	t.Run("non-REALITY inbound is skipped while every REALITY one is derived", func(t *testing.T) {
		cfg := &XrayConfig{Inbounds: []XrayInbound{
			{Port: 443, StreamSettings: XrayStreamSettings{Security: "reality", RealitySettings: XrayRealitySettings{Dest: "a.example.net:443", ServerNames: []string{"a.example.net"}}}},
			{Port: 80, StreamSettings: XrayStreamSettings{Security: "none"}},
			{Port: 8443, StreamSettings: XrayStreamSettings{Security: "reality", RealitySettings: XrayRealitySettings{Dest: "b.example.net:443", ServerNames: []string{"b.example.net"}}}},
		}}
		listeners, err := appliedRealityListeners(cfg, EngineProfileLegacy)
		if err != nil {
			t.Fatalf("appliedRealityListeners: %v", err)
		}
		if len(listeners) != 2 || listeners[1].inbound != 2 || listeners[1].serverName != "b.example.net" {
			t.Fatalf("listeners = %+v, want the two REALITY listeners with their inbound indexes", listeners)
		}
	})

	t.Run("dial destination error from one inbound names its index", func(t *testing.T) {
		cfg := &XrayConfig{Inbounds: []XrayInbound{
			{StreamSettings: XrayStreamSettings{Security: "reality", RealitySettings: XrayRealitySettings{Dest: "a.example.net:443", ServerNames: []string{"a.example.net"}}}},
			{StreamSettings: XrayStreamSettings{Security: "reality", RealitySettings: XrayRealitySettings{ServerNames: []string{"b.example.net"}}}},
		}}
		_, err := appliedRealityListeners(cfg, EngineProfileLegacy)
		if !errors.Is(err, ErrTargetRevalidation) || !strings.Contains(err.Error(), "inbound 1") {
			t.Fatalf("error = %v, want the refusing inbound index", err)
		}
	})
}
