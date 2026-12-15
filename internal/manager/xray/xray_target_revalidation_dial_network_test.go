package xray

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestXrayInstall_LegacyDialNetworkSelectsVerifiedEndpoints proves the selected
// legacy engine's effective dial network is derived from the exact applied
// bytes: a configured family-specific network verifies only the resolved
// endpoints it can use, a network with no usable resolved address refuses
// before any probe or upload, and an inferred or explicit supported tcp dial on
// the same working IPv4 endpoint installs with one upload. Every refusal is
// proven on the counted sink with zero uploads and unchanged incumbent bytes.
func TestXrayInstall_LegacyDialNetworkSelectsVerifiedEndpoints(t *testing.T) {
	const target = "legacy-dial.example.net"

	aOnlyReplies := deploymentDNSReplies(target,
		surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
		surfaceHostVerboseReply(target, "AAAA", "NOERROR", nil, []string{surfaceDNSSOA(target)}), 0)
	aaaaOnlyReplies := deploymentDNSReplies(target,
		surfaceHostVerboseReply(target, "A", "NOERROR", nil, []string{surfaceDNSSOA(target)}), 0,
		surfaceHostVerboseReply(target, "AAAA", "NOERROR", []string{surfaceDNSRecord(target, "AAAA", "2001:db8::20")}, nil), 0)
	dualReplies := deploymentDNSReplies(target,
		surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
		surfaceHostVerboseReply(target, "AAAA", "NOERROR", []string{surfaceDNSRecord(target, "AAAA", "2001:db8::20")}, nil), 0)
	repairParams := func() map[string]any {
		return map[string]any{"port": 8444, "engine_profile": "legacy"}
	}

	t.Run("explicit tcp6 with a terminal A-only answer refuses before any probe or upload", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"type": "tcp6"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: aOnlyReplies}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		server, dialed, err := installWithDeploymentDNS(t, 2110, retained, repairParams(),
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an IPv6-only engine dial with no resolved IPv6 endpoint", err)
		}
		for _, want := range []string{"tcp6", "IPv6 (AAAA)", "IPv4 (A)"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if len(dialed()) != 0 {
			t.Fatalf("dialed %v, want no probe of an endpoint the tcp6 dial network cannot use", dialed())
		}
		if cmds := strings.Join(mockSSH.issuedDNSCommands(), "\n"); !strings.Contains(cmds, "-t AAAA") || !strings.Contains(cmds, "-t A '") {
			t.Fatalf("DNS commands = %q, want both family lookups issued to observe the terminal A-only answer", cmds)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		if got := parsed.Inbounds[0].StreamSettings.RealitySettings.Type; got != "tcp6" {
			t.Fatalf("incumbent dial type = %q, want the retained tcp6 unchanged", got)
		}
	})

	t.Run("explicit tcp on the same working IPv4 endpoint uploads once", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"type": "tcp"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: aOnlyReplies}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 2111, retained, repairParams(),
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (explicit tcp): %v", err)
		}
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved IPv4 endpoint", got)
		}
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if reality.Type != "tcp" {
			t.Fatalf("dial type = %q, want the retained explicit tcp", reality.Type)
		}
		if reality.Dest != target+":443" {
			t.Fatalf("dest = %q, want the retained hostname %q", reality.Dest, target+":443")
		}
	})

	t.Run("inferred tcp on the same working IPv4 endpoint uploads once", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", nil)
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: aOnlyReplies}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 2112, retained, repairParams(),
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (inferred tcp): %v", err)
		}
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the resolved IPv4 endpoint", got)
		}
		parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
		if got := parsed.Inbounds[0].StreamSettings.RealitySettings.Type; got != "" {
			t.Fatalf("dial type = %q, want the inferred tcp left unwritten", got)
		}
	})

	t.Run("explicit tcp4 verifies only the IPv4 endpoint and ignores an incompatible AAAA", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"type": "tcp4"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dualReplies}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		bad6 := startRevalidationTLSServer(t, cert, []string{"http/1.1"})
		_, dialed, err := installWithDeploymentDNS(t, 2113, retained, repairParams(),
			mockSSH, map[string]string{"192.0.2.9": good, "2001:db8::20": bad6}, rootCAs)
		if err != nil {
			t.Fatalf("Install (tcp4 dual-stack): %v", err)
		}
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want only the IPv4 endpoint the tcp4 network can use", got)
		}
	})

	t.Run("explicit tcp6 verifies only the IPv6 endpoint on a dual-stack host", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"type": "tcp6"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: dualReplies}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good6 := startRevalidationTLSServer(t, cert, nil)
		bad4 := startRevalidationTLSServer(t, cert, []string{"http/1.1"})
		_, dialed, err := installWithDeploymentDNS(t, 2114, retained, repairParams(),
			mockSSH, map[string]string{"192.0.2.9": bad4, "2001:db8::20": good6}, rootCAs)
		if err != nil {
			t.Fatalf("Install (tcp6 dual-stack): %v", err)
		}
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		if got := strings.Join(dialed(), ","); got != "[2001:db8::20]:443" {
			t.Fatalf("dialed = %q, want only the IPv6 endpoint the tcp6 network can use", got)
		}
	})

	t.Run("explicit tcp4 with a terminal AAAA-only answer refuses before any probe or upload", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"type": "tcp4"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: aaaaOnlyReplies}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good6 := startRevalidationTLSServer(t, cert, nil)
		server, dialed, err := installWithDeploymentDNS(t, 2115, retained, repairParams(),
			mockSSH, map[string]string{"2001:db8::20": good6}, rootCAs)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an IPv4-only engine dial with no resolved IPv4 endpoint", err)
		}
		for _, want := range []string{"tcp4", "IPv4 (A)", "IPv6 (AAAA)"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if len(dialed()) != 0 {
			t.Fatalf("dialed %v, want no probe of an endpoint the tcp4 dial network cannot use", dialed())
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("legacy unprovable dial type refuses before any lookup or upload", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"type": "udp"})
		mockSSH, server, calls, err := installWithRetainedConfig(t, 2116, retained, repairParams())
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an unmeasurable legacy dial network", err)
		}
		if !strings.Contains(err.Error(), `"udp" cannot be verified`) {
			t.Fatalf("error = %q, want the unprovable dial type named", err.Error())
		}
		if *calls != 0 {
			t.Fatalf("revalidation called %d times, want refusal before any target lookup", *calls)
		}
		if cmds := mockSSH.issuedDNSCommands(); len(cmds) != 0 {
			t.Fatalf("DNS commands = %v, want none before the refusal", cmds)
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("scan evidence with no endpoint for the dial network refuses before upload", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", map[string]any{"type": "tcp4"})
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: aOnlyReplies}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		params := map[string]any{
			"port":           8444,
			"engine_profile": "legacy",
			"vless_options": &models.VLESSInstallOptions{
				Port:         "8444",
				ServerName:   target,
				ScanEvidence: compatibleTargetEvidence(target, []string{"2001:db8::20"}),
			},
		}
		server, _, err := installWithDeploymentDNS(t, 2117, retained, params,
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for scan evidence with no address the tcp4 dial network can use", err)
		}
		if !strings.Contains(err.Error(), "tcp4") || !strings.Contains(err.Error(), "carries no address") {
			t.Fatalf("error = %q, want the unusable evidence and dial network named", err.Error())
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})

	t.Run("retained secondary listener's tcp6 dial network refuses an A-only target", func(t *testing.T) {
		retained := retainedRealityConfigWith(t, []string{target}, target+":443", nil)
		var doc map[string]any
		if err := json.Unmarshal(retained, &doc); err != nil {
			t.Fatalf("unmarshal retained config: %v", err)
		}
		primary := doc["inbounds"].([]any)[0].(map[string]any)
		secondaryRaw, err := json.Marshal(primary)
		if err != nil {
			t.Fatalf("marshal secondary inbound: %v", err)
		}
		var secondary map[string]any
		if err := json.Unmarshal(secondaryRaw, &secondary); err != nil {
			t.Fatalf("unmarshal secondary inbound: %v", err)
		}
		secondary["port"] = 54321
		secondary["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["type"] = "tcp6"
		doc["inbounds"] = []any{primary, secondary}
		retained, err = json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatalf("marshal retained config: %v", err)
		}
		mockSSH := &dnsAnsweringSSH{mockXraySSHClient: newMockXraySSHClient(), replies: aOnlyReplies}
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		server, dialed, err := installWithDeploymentDNS(t, 2118, retained, repairParams(),
			mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a secondary tcp6 listener", err)
		}
		if !strings.Contains(err.Error(), "tcp6") || !strings.Contains(err.Error(), "IPv6 (AAAA)") {
			t.Fatalf("error = %q, want the unprovable tcp6 dial network named", err.Error())
		}
		if len(dialed()) != 0 {
			t.Fatalf("dialed %v, want no probe of an endpoint the tcp6 listener cannot dial", dialed())
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
	})
}

// TestRevalidateSelectedTarget_RefusesIncompleteEndpointScope proves a proof
// request never runs without a target hostname, a valid target, a deployment
// environment or a derived dial network, and that each refusal happens before
// the resolver or dialer is touched.
func TestRevalidateSelectedTarget_RefusesIncompleteEndpointScope(t *testing.T) {
	const serverHost = "198.51.100.5"
	countingEnv := func() (targetRevalidationEnv, *int) {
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
	cases := []struct {
		name  string
		scope RealityEndpointScope
		noEnv bool
		want  string
	}{
		{
			name:  "empty target",
			scope: RealityEndpointScope{Networks: []RealityDialNetwork{RealityDialTCP}},
			want:  "no target hostname was selected",
		},
		{
			name:  "invalid target hostname",
			scope: RealityEndpointScope{Target: "bad host name.example", Networks: []RealityDialNetwork{RealityDialTCP}},
			want:  "invalid target hostname",
		},
		{
			name:  "missing deployment environment",
			scope: RealityEndpointScope{Target: "scope-check.example.net", Networks: []RealityDialNetwork{RealityDialTCP}},
			noEnv: true,
			want:  "deployment-equivalent environment is unavailable",
		},
		{
			name:  "no derived dial network",
			scope: RealityEndpointScope{Target: "scope-check.example.net"},
			want:  "no REALITY dial network was derived",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var env targetRevalidationEnv
			calls := new(int)
			if !tc.noEnv {
				env, calls = countingEnv()
			}
			err := revalidateSelectedTarget(context.Background(), serverHost, tc.scope, nil, env)
			if !errors.Is(err, ErrTargetRevalidation) {
				t.Fatalf("error = %v, want ErrTargetRevalidation", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), tc.want)
			}
			if *calls != 0 {
				t.Fatalf("resolver or dialer called %d times, want refusal before any probe", *calls)
			}
		})
	}
}

// TestRealityEndpointScopeSelectsUsableEndpoints pins the endpoint scope's
// family filter, per-network requirement and refusal messages the
// deployment-host proof relies on.
func TestRealityEndpointScopeSelectsUsableEndpoints(t *testing.T) {
	v4 := net.ParseIP("192.0.2.9")
	v6 := net.ParseIP("2001:db8::20")

	tcp4Scope := RealityEndpointScope{Target: "a.example.net", Networks: []RealityDialNetwork{RealityDialTCP4}}
	if got := tcp4Scope.usableIPs([]net.IP{v4, v6}); len(got) != 1 || !got[0].Equal(v4) {
		t.Fatalf("tcp4 usable IPs = %v, want only the IPv4 endpoint", got)
	}
	if got := tcp4Scope.usableAddressStrings([]string{"192.0.2.9", "2001:db8::20", "not-an-ip"}); len(got) != 1 || got[0] != "192.0.2.9" {
		t.Fatalf("tcp4 usable evidence strings = %v, want only the IPv4 entry", got)
	}
	if err := tcp4Scope.requireUsable([]net.IP{v4}); err != nil {
		t.Fatalf("tcp4 requireUsable with an IPv4 answer: %v", err)
	}
	if err := tcp4Scope.requireUsable([]net.IP{v6}); err == nil || !strings.Contains(err.Error(), "tcp4") || !strings.Contains(err.Error(), "IPv6 (AAAA) addresses only") {
		t.Fatalf("tcp4 requireUsable error = %v, want the unusable IPv6-only answer named", err)
	}

	mixed := RealityEndpointScope{Target: "a.example.net", Networks: []RealityDialNetwork{RealityDialTCP4, RealityDialTCP6}}
	if err := mixed.requireUsable([]net.IP{v4}); err == nil || !strings.Contains(err.Error(), "tcp6") {
		t.Fatalf("mixed requireUsable error = %v, want the family-less tcp6 network named", err)
	}
	if got := mixed.describeNetworks(); got != "tcp4, tcp6" {
		t.Fatalf("describeNetworks = %q, want %q", got, "tcp4, tcp6")
	}

	tcpScope := RealityEndpointScope{Target: "a.example.net", Networks: []RealityDialNetwork{RealityDialTCP}}
	if err := tcpScope.requireUsable(nil); err == nil || !strings.Contains(err.Error(), "IPv4 or IPv6") {
		t.Fatalf("tcp requireUsable error = %v, want the family requirement named", err)
	}
	if err := tcpScope.validate(); err != nil {
		t.Fatalf("tcp scope validate: %v", err)
	}
	if err := (RealityEndpointScope{Target: "a.example.net"}).validate(); err == nil || !strings.Contains(err.Error(), "no REALITY dial network") {
		t.Fatalf("empty scope validate error = %v, want a missing dial-network refusal", err)
	}
	if err := (RealityEndpointScope{Target: "a.example.net", Networks: []RealityDialNetwork{"udp"}}).validate(); err == nil || !strings.Contains(err.Error(), `"udp" cannot be verified`) {
		t.Fatalf("unknown network validate error = %v, want an unverifiable dial-network refusal", err)
	}
}
