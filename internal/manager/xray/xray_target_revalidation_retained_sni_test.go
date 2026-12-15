package xray

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestXrayInstall_PrimarySNIChangePreservesRetainedAcceptedSNI proves an
// explicit primary REALITY SNI change follows a retained listener that mirrors
// the managed inbound's old primary name and destination while keeping every
// additional accepted SNI that listener carried, leaves a port-only repair's
// retained accepted names untouched, and refuses before any lookup or upload
// when a retained listener does not present the old primary name. Every
// refusal is proven on the counted sink with zero uploads and unchanged
// incumbent bytes; each legitimate positive uploads exactly once.
func TestXrayInstall_PrimarySNIChangePreservesRetainedAcceptedSNI(t *testing.T) {
	const oldSNI = "switch-primary.example.net"
	const newSNI = "retained-new.example.net"
	const alias = "retained-alias.example.net"

	dnsReplies := func(target string) map[string]dnsReply {
		return deploymentDNSReplies(target,
			surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
			surfaceHostVerboseReply(target, "AAAA", "NOERROR", nil, []string{surfaceDNSSOA(target)}), 0)
	}
	positive := func(t *testing.T, serverID int64, retained []byte, observedTarget string, params map[string]any) (*dnsAnsweringSSH, []string) {
		t.Helper()
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dnsReplies(observedTarget)}
		cert, rootCAs := revalidationTestCertificate(t, observedTarget)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, serverID, retained, params,
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		return mockSSH, dialed()
	}
	sniChangeParams := func() map[string]any {
		return map[string]any{"port": 8444, "engine_profile": "modern_pq", "server_name": newSNI}
	}

	t.Run("genuinely mirrored listener follows and uploads once", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{oldSNI}, oldSNI+":443", nil, false)
		mockSSH, dialed := positive(t, 2100, retained, newSNI, sniChangeParams())
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		if got := strings.Join(dialed, ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the revalidated new-SNI endpoint", got)
		}
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		for i := 0; i < 2; i++ {
			reality := parsed.Inbounds[i].StreamSettings.RealitySettings
			if len(reality.ServerNames) != 1 || reality.ServerNames[0] != newSNI {
				t.Fatalf("inbound %d serverNames = %v, want [%s]", i, reality.ServerNames, newSNI)
			}
			if reality.Dest != newSNI+":443" {
				t.Fatalf("inbound %d dest = %q, want %q", i, reality.Dest, newSNI+":443")
			}
		}
	})

	t.Run("retained secondary with extra accepted names keeps them on success", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{oldSNI, alias}, oldSNI+":443", nil, false)
		mockSSH, _ := positive(t, 2101, retained, newSNI, sniChangeParams())
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		primary := parsed.Inbounds[0].StreamSettings.RealitySettings
		if len(primary.ServerNames) != 1 || primary.ServerNames[0] != newSNI {
			t.Fatalf("primary serverNames = %v, want [%s]", primary.ServerNames, newSNI)
		}
		high := parsed.Inbounds[1].StreamSettings.RealitySettings
		if len(high.ServerNames) != 2 || high.ServerNames[0] != newSNI || high.ServerNames[1] != alias {
			t.Fatalf("retained secondary serverNames = %v, want [%s %s] with the additional accepted SNI preserved", high.ServerNames, newSNI, alias)
		}
		if high.Dest != newSNI+":443" {
			t.Fatalf("retained secondary dest = %q, want the followed destination %q", high.Dest, newSNI+":443")
		}
	})

	t.Run("managed inbound keeps its additional accepted names", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{oldSNI}, oldSNI+":443", nil, false)
		var doc map[string]any
		if err := json.Unmarshal(retained, &doc); err != nil {
			t.Fatalf("unmarshal retained config: %v", err)
		}
		primary := doc["inbounds"].([]any)[0].(map[string]any)
		primary["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["serverNames"] = []any{oldSNI, alias}
		retained, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatalf("marshal retained config: %v", err)
		}
		mockSSH, _ := positive(t, 2104, retained, newSNI, sniChangeParams())
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		primaryReality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if len(primaryReality.ServerNames) != 2 || primaryReality.ServerNames[0] != newSNI || primaryReality.ServerNames[1] != alias {
			t.Fatalf("managed inbound serverNames = %v, want [%s %s] with its additional accepted SNI preserved", primaryReality.ServerNames, newSNI, alias)
		}
		high := parsed.Inbounds[1].StreamSettings.RealitySettings
		if len(high.ServerNames) != 1 || high.ServerNames[0] != newSNI {
			t.Fatalf("mirrored secondary serverNames = %v, want [%s]", high.ServerNames, newSNI)
		}
	})

	t.Run("port-only repair keeps the retained accepted names untouched", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{oldSNI, alias}, oldSNI+":443", nil, false)
		mockSSH, _ := positive(t, 2102, retained, oldSNI,
			map[string]any{"port": 8444, "engine_profile": "modern_pq"})
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		high := parsed.Inbounds[1].StreamSettings.RealitySettings
		if len(high.ServerNames) != 2 || high.ServerNames[0] != oldSNI || high.ServerNames[1] != alias {
			t.Fatalf("retained secondary serverNames = %v, want the untouched [%s %s]", high.ServerNames, oldSNI, alias)
		}
	})

	t.Run("retained listener not presenting the old primary name refuses before upload", func(t *testing.T) {
		retained := retainedTwoInboundRealityConfig(t, []string{alias, oldSNI}, oldSNI+":443", nil, false)
		mockSSH, server, calls, err := installWithRetainedConfig(t, 2103, retained, sniChangeParams())
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a retained listener whose primary SNI is not the old managed name", err)
		}
		for _, want := range []string{alias, newSNI, "inbound 1", "accepted SNIs"} {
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
		high := parsed.Inbounds[1].StreamSettings.RealitySettings
		if len(high.ServerNames) != 2 || high.ServerNames[0] != alias || high.ServerNames[1] != oldSNI {
			t.Fatalf("incumbent secondary serverNames = %v, want the retained [%s %s] unchanged", high.ServerNames, alias, oldSNI)
		}
	})
}
