package xray

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// mustParseXrayConfig parses a configuration fixture and fails the test when
// it cannot be decoded.
func mustParseXrayConfig(t *testing.T, data []byte) *XrayConfig {
	t.Helper()
	cfg, err := ParseXrayConfig(data)
	if err != nil {
		t.Fatalf("ParseXrayConfig: %v", err)
	}
	return cfg
}

// assertRetainedTarget proves a retained modern realitySettings.target was
// kept as written and not silently rewritten by the repair.
func assertRetainedTarget(t *testing.T, cfgBytes []byte, want string) {
	t.Helper()
	parsed := mustParseXrayConfig(t, cfgBytes)
	raw := parsed.Inbounds[0].StreamSettings.RealitySettings.Target
	if len(raw) == 0 {
		t.Fatal("retained realitySettings.target is absent; want it kept as written")
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal retained target %s: %v", string(raw), err)
	}
	if got != want {
		t.Fatalf("retained target = %q, want %q", got, want)
	}
}

// TestXrayInstall_RefusesOverridingModernRealityTargetBeforeUpload proves the
// preflight validates the destination the selected engine actually dials: the
// modern engine's realitySettings.target overrides the legacy dest, so a
// retained target that does not match the intended SNI refuses before any
// lookup, upload or host mutation on both a port-only repair and an SNI change,
// and a target this build cannot decode also refuses.
func TestXrayInstall_RefusesOverridingModernRealityTargetBeforeUpload(t *testing.T) {
	const sni = "example.com"

	t.Run("modern target overriding a matching dest refuses a port-only repair", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{sni}, sni+":443", map[string]any{"target": "tls-origin.example.net:443"})
		params := map[string]any{"port": 8444, "engine_profile": "modern_pq"}
		mockSSH, server, calls, err := installWithRetainedConfig(t, 990, retained, params)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an overriding modern target", err)
		}
		for _, want := range []string{"tls-origin.example.net:443", sni} {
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
		assertRetainedTarget(t, mockSSH.files[XrayConfigPath], "tls-origin.example.net:443")
	})

	t.Run("modern target matching the old SNI refuses an SNI change", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{"old.example.com"}, "old.example.com:443",
			map[string]any{"target": "old.example.com:443"})
		params := map[string]any{
			"port":           8444,
			"engine_profile": "modern_pq",
			"vless_options":  &models.VLESSInstallOptions{Port: "8444", ServerName: "new.example.com", Flow: "xtls-rprx-vision"},
		}
		mockSSH, server, calls, err := installWithRetainedConfig(t, 991, retained, params)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a retained target left by an SNI change", err)
		}
		for _, want := range []string{"old.example.com:443", "new.example.com"} {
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
		assertRetainedTarget(t, mockSSH.files[XrayConfigPath], "old.example.com:443")
		retainedServerNames := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath]).Inbounds[0].StreamSettings.RealitySettings.ServerNames
		if len(retainedServerNames) != 1 || retainedServerNames[0] != "old.example.com" {
			t.Fatalf("serverNames = %v, want the retained [old.example.com] untouched", retainedServerNames)
		}
	})

	t.Run("modern target that cannot be decoded as a destination refuses", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{sni}, sni+":443",
			map[string]any{"target": map[string]any{"host": sni}})
		mockSSH, server, calls, err := installWithRetainedConfig(t, 992, retained,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"})
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an undecodable modern target", err)
		}
		for _, want := range []string{"realitySettings.target", "not a destination"} {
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

	t.Run("bare port modern target resolves to localhost and refuses", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{sni}, sni+":443", map[string]any{"target": 8443})
		mockSSH, server, calls, err := installWithRetainedConfig(t, 993, retained,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"})
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a bare port target", err)
		}
		for _, want := range []string{"localhost:8443", sni} {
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
}

// TestXrayInstall_AppliesMatchedModernAndLegacyRealityDestinations proves the
// paired positive controls: a modern config whose effective target matches the
// intended SNI still repairs (port-only and SNI change) with both fields and
// retained identity preserved, a null target falls back to the legacy dest,
// and the legacy engine dials its matching dest while leaving an unknown
// modern target untouched.
func TestXrayInstall_AppliesMatchedModernAndLegacyRealityDestinations(t *testing.T) {
	dnsReplies := func(target string) map[string]dnsReply {
		return deploymentDNSReplies(target,
			surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
			surfaceHostVerboseReply(target, "AAAA", "NOERROR", nil, []string{surfaceDNSSOA(target)}), 0)
	}

	t.Run("matched modern target and dest install on a port-only repair", func(t *testing.T) {
		const target = "modern-match.example.net"
		retained := retainedRealityConfigWith(t, []string{target}, target+":443",
			map[string]any{"target": target + ":443"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dnsReplies(target)}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 994, retained,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"},
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (matched modern repair): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved target endpoint", got)
		}
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		uploaded := mockSSH.files[XrayConfigPath]
		parsed := mustParseXrayConfig(t, uploaded)
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if parsed.Inbounds[0].Port != 8444 {
			t.Fatalf("listen port = %d, want the requested repair port 8444", parsed.Inbounds[0].Port)
		}
		if reality.Dest != target+":443" {
			t.Fatalf("dest = %q, want the retained hostname %q", reality.Dest, target+":443")
		}
		if len(reality.ServerNames) != 1 || reality.ServerNames[0] != target {
			t.Fatalf("serverNames = %v, want [%s]", reality.ServerNames, target)
		}
		assertRetainedTarget(t, uploaded, target+":443")
		retainedReality := mustParseXrayConfig(t, retained).Inbounds[0].StreamSettings.RealitySettings
		if reality.PrivateKey != retainedReality.PrivateKey {
			t.Fatal("repair rotated the retained REALITY private key")
		}
		if len(reality.ShortIDs) != 1 || reality.ShortIDs[0] != "0123456789abcdef" {
			t.Fatalf("shortIds = %v, want the retained identity", reality.ShortIDs)
		}
		if len(parsed.Inbounds[0].Settings.Clients) != 1 || parsed.Inbounds[0].Settings.Clients[0].ID != "e1111111-2222-4333-8444-555555555555" {
			t.Fatalf("clients = %+v, want the retained client preserved", parsed.Inbounds[0].Settings.Clients)
		}
	})

	t.Run("matched modern target survives an SNI change without being rewritten", func(t *testing.T) {
		const oldSNI = "old-modern.example.net"
		const newSNI = "new-modern.example.net"
		retained := retainedRealityConfigWith(t, []string{oldSNI}, oldSNI+":443",
			map[string]any{"target": newSNI + ":443"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dnsReplies(newSNI)}
		cert, rootCAs := revalidationTestCertificate(t, newSNI)
		good := startRevalidationTLSServer(t, cert, nil)
		params := map[string]any{
			"port":           8444,
			"engine_profile": "modern_pq",
			"vless_options":  &models.VLESSInstallOptions{Port: "8444", ServerName: newSNI, Flow: "xtls-rprx-vision"},
		}
		_, dialed, err := installWithDeploymentDNS(t, 995, retained, params,
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (matched modern SNI change): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the new SNI endpoint", got)
		}
		uploaded := mockSSH.files[XrayConfigPath]
		parsed := mustParseXrayConfig(t, uploaded)
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if len(reality.ServerNames) != 1 || reality.ServerNames[0] != newSNI {
			t.Fatalf("serverNames = %v, want [%s]", reality.ServerNames, newSNI)
		}
		if reality.Dest != newSNI+":443" {
			t.Fatalf("dest = %q, want the new hostname %q", reality.Dest, newSNI+":443")
		}
		assertRetainedTarget(t, uploaded, newSNI+":443")
	})

	t.Run("modern engine refuses an explicit null target before upload", func(t *testing.T) {
		const target = "null-target.example.net"
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"target": nil})
		mockSSH, server, calls, err := installWithRetainedConfig(t, 996, retained,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"})
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an explicit null modern target", err)
		}
		// The pinned modern builder replaces dest with the present null bytes
		// and compiles the zero port, so the server would dial localhost:0
		// instead of the revalidated origin.
		for _, want := range []string{"localhost:0", target} {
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
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		if got := string(parsed.Inbounds[0].StreamSettings.RealitySettings.Target); got != "null" {
			t.Fatalf("retained target = %q, want the explicit null kept as written", got)
		}
	})

	t.Run("modern engine with target omitted falls back to dest and installs", func(t *testing.T) {
		const target = "omitted-target.example.net"
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", nil)
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dnsReplies(target)}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 998, retained,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"},
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (modern omitted target): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved legacy dest endpoint", got)
		}
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if len(reality.Target) != 0 {
			t.Fatalf("target = %s, want an omitted target to stay omitted", string(reality.Target))
		}
		if reality.Dest != target+":443" {
			t.Fatalf("dest = %q, want the retained hostname %q", reality.Dest, target+":443")
		}
	})

	t.Run("legacy engine ignores an explicit null target and keeps it written", func(t *testing.T) {
		const target = "legacy-null.example.net"
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"target": nil})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dnsReplies(target)}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 999, retained,
			map[string]any{"port": 8444, "engine_profile": "legacy"},
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (legacy null target): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the legacy dest endpoint", got)
		}
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		uploaded := mockSSH.files[XrayConfigPath]
		if !strings.Contains(string(uploaded), `"target": null`) {
			t.Fatalf("uploaded config dropped the retained explicit null target: %s", uploaded)
		}
		parsed := mustParseXrayConfig(t, uploaded)
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if got := string(reality.Target); got != "null" {
			t.Fatalf("retained target = %q, want the explicit null kept as written", got)
		}
		if reality.Dest != target+":443" {
			t.Fatalf("dest = %q, want the retained hostname %q", reality.Dest, target+":443")
		}
	})

	t.Run("legacy engine dials its matching dest and keeps an unknown target untouched", func(t *testing.T) {
		const target = "legacy-match.example.net"
		retained := retainedRealityConfigWith(t, []string{target}, target+":443",
			map[string]any{"target": "other-origin.example.net:443"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dnsReplies(target)}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 997, retained,
			map[string]any{"port": 8444, "engine_profile": "legacy"},
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (legacy matching dest): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the legacy dest endpoint", got)
		}
		uploaded := mockSSH.files[XrayConfigPath]
		parsed := mustParseXrayConfig(t, uploaded)
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if parsed.Inbounds[0].Port != 8444 {
			t.Fatalf("listen port = %d, want 8444", parsed.Inbounds[0].Port)
		}
		if reality.Dest != target+":443" {
			t.Fatalf("dest = %q, want the retained hostname %q", reality.Dest, target+":443")
		}
		assertRetainedTarget(t, uploaded, "other-origin.example.net:443")
	})
}
