package xray

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// uploadCount reports how many times the mock accepted a config upload, so a
// refusal oracle can prove no upload was even attempted.
func (m *mockXraySSHClient) uploadCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.uploads
}

// surfaceDNSRecord renders one verbose-format record line in the shape
// `host -v` prints.
func surfaceDNSRecord(owner, recordType, value string) string {
	return strings.TrimSuffix(owner, ".") + ".\t60\tIN\t" + recordType + "\t" + value
}

func surfaceDNSSOA(zone string) string {
	return surfaceDNSRecord(zone, "SOA", "ns."+zone+". hostmaster."+zone+". 1 7200 900 1209600 86400")
}

func surfaceDNSNS(zone string) string {
	return surfaceDNSRecord(zone, "NS", "ns1."+zone+".")
}

// surfaceHostVerboseReply renders one `host -v` family reply: header, flags,
// answer and authority sections surrounded by the lines BIND prints.
func surfaceHostVerboseReply(domain, recordType, status string, answers, authority []string) string {
	var b strings.Builder
	b.WriteString("Trying \"" + domain + "\"\n")
	b.WriteString(";; ->>HEADER<<- opcode: QUERY, status: " + status + ", id: 4242\n")
	b.WriteString(";; flags: qr rd ra; QUERY: 1, ANSWER: " + strconv.Itoa(len(answers)) +
		", AUTHORITY: " + strconv.Itoa(len(authority)) + ", ADDITIONAL: 0\n\n")
	b.WriteString(";; QUESTION SECTION:\n;" + domain + ".\t\t\tIN\t" + recordType + "\n\n")
	if len(answers) > 0 {
		b.WriteString(";; ANSWER SECTION:\n" + strings.Join(answers, "\n") + "\n\n")
	}
	if len(authority) > 0 {
		b.WriteString(";; AUTHORITY SECTION:\n" + strings.Join(authority, "\n") + "\n\n")
	}
	b.WriteString("Received 61 bytes from 127.0.0.53#53 in 18 ms\n")
	return b.String()
}

// familyProofReplies builds the deployment-host resolver replies for one
// dialect: host(1) answers directly, dig(1) keys the same output under the dig
// command the adapter issues.
func familyProofReplies(tool, target, aAnswer string, aCode int, aaaaAnswer string, aaaaCode int) map[string]dnsReply {
	replies := deploymentDNSReplies(target, aAnswer, aCode, aaaaAnswer, aaaaCode)
	if tool != "dig" {
		return replies
	}
	for k, v := range replies {
		switch {
		case strings.HasPrefix(k, "command -v "):
			v.out = "/usr/bin/dig\n"
			replies[k] = v
		case strings.HasPrefix(k, "LC_ALL=C host -v "):
			delete(replies, k)
			replies[strings.Replace(k, "host -v ", "dig +noall +comments +answer +authority +search ", 1)] = v
		}
	}
	return replies
}

// TestXrayInstall_TerminalFamilyProofAttribution drives the real Install write
// guard through both resolver utilities: the negative proof must cover the
// alias chain's terminal owner, a covering SOA with the zone's own NS set is
// valid Type 1 NODATA, a foreign-zone SOA or NS-only referral refuses, and the
// both-family and explicit-failure controls keep their behaviour. Every refusal
// proves zero uploads and an untouched incumbent on the same counted sink as
// the positives.
func TestXrayInstall_TerminalFamilyProofAttribution(t *testing.T) {
	const target = "proof-attribution.example.net"
	const origin = "origin.example.org."
	cases := []struct {
		name          string
		aAnswers      []string
		aaaaAnswers   []string
		aaaaAuthority []string
		aaaaStatus    string
		reject        bool
		wantErr       []string
		wantDials     int
	}{
		{
			name:          "terminal-zone SOA after alias installs",
			aAnswers:      []string{surfaceDNSRecord(target, "A", "192.0.2.9")},
			aaaaAnswers:   []string{surfaceDNSRecord(target, "CNAME", origin)},
			aaaaAuthority: []string{surfaceDNSSOA("example.org")},
			wantDials:     1,
		},
		{
			name:          "wrong source-zone SOA after alias refuses",
			aAnswers:      []string{surfaceDNSRecord(target, "A", "192.0.2.9")},
			aaaaAnswers:   []string{surfaceDNSRecord(target, "CNAME", origin)},
			aaaaAuthority: []string{surfaceDNSSOA("example.net")},
			reject:        true,
			wantErr:       []string{"does not cover the destination", "origin.example.org"},
		},
		{
			name:          "valid Type 1 NODATA with same-zone NS installs",
			aAnswers:      []string{surfaceDNSRecord(target, "A", "192.0.2.9")},
			aaaaAnswers:   []string{surfaceDNSRecord(target, "CNAME", origin)},
			aaaaAuthority: []string{surfaceDNSSOA("example.org"), surfaceDNSNS("example.org")},
			wantDials:     1,
		},
		{
			name:          "NS-only referral refuses",
			aAnswers:      []string{surfaceDNSRecord(target, "A", "192.0.2.9")},
			aaaaAnswers:   []string{surfaceDNSRecord(target, "CNAME", origin)},
			aaaaAuthority: []string{surfaceDNSNS("example.org")},
			reject:        true,
			wantErr:       []string{"delegation (NS)"},
		},
		{
			name:       "explicit failure refuses",
			aAnswers:   []string{surfaceDNSRecord(target, "A", "192.0.2.9")},
			aaaaStatus: "SERVFAIL",
			reject:     true,
			wantErr:    []string{"SERVFAIL"},
		},
		{
			name:     "both families install and dial every endpoint",
			aAnswers: []string{surfaceDNSRecord(target, "A", "192.0.2.9")},
			aaaaAnswers: []string{
				surfaceDNSRecord(target, "CNAME", origin),
				surfaceDNSRecord("origin.example.org", "AAAA", "2001:db8::20"),
			},
			wantDials: 2,
		},
	}
	for _, tool := range []string{"host", "dig"} {
		t.Run(tool, func(t *testing.T) {
			cert, rootCAs := revalidationTestCertificate(t, target)
			good := startRevalidationTLSServer(t, cert, nil)
			routes := map[string]string{"192.0.2.9": good, "2001:db8::20": good}
			for i, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					status := tc.aaaaStatus
					if status == "" {
						status = "NOERROR"
					}
					mockSSH := &dnsAnsweringSSH{
						mockXraySSHClient: newMockXraySSHClient(),
						replies: familyProofReplies(tool, target,
							surfaceHostVerboseReply(target, "A", "NOERROR", tc.aAnswers, nil), 0,
							surfaceHostVerboseReply(target, "AAAA", status, tc.aaaaAnswers, tc.aaaaAuthority), 0),
					}
					retained := retainedRealityConfig(t, []string{target}, target+":443")
					server, dialed, err := installWithDeploymentDNS(t, int64(2000+i), retained,
						map[string]any{"port": 8444, "engine_profile": "legacy"},
						mockSSH, routes, rootCAs)
					if tc.reject {
						if !errors.Is(err, ErrTargetRevalidation) {
							t.Fatalf("error = %v, want ErrTargetRevalidation", err)
						}
						for _, want := range tc.wantErr {
							if !strings.Contains(err.Error(), want) {
								t.Fatalf("error = %q, want it to name %q", err.Error(), want)
							}
						}
						if len(dialed()) != 0 {
							t.Fatalf("dialed %v, want no probe of an unproved family", dialed())
						}
						assertInstallUnmutated(t, mockSSH.mockXraySSHClient, retained, server)
						return
					}
					if err != nil {
						t.Fatalf("Install: %v", err)
					}
					if n := mockSSH.uploadCount(); n != 1 {
						t.Fatalf("uploads = %d, want the single replacement config upload", n)
					}
					if got := len(dialed()); got != tc.wantDials {
						t.Fatalf("dials = %d (%v), want %d", got, dialed(), tc.wantDials)
					}
					parsed := mustParseXrayConfig(t, mockSSH.files[XrayConfigPath])
					reality := parsed.Inbounds[0].StreamSettings.RealitySettings
					if reality.Dest != target+":443" {
						t.Fatalf("dest = %q, want the hostname %q", reality.Dest, target+":443")
					}
				})
			}
		})
	}
}

// TestXrayInstall_RefusesNonTerminalFamilyAnswerBeforeUpload drives the real
// Install write guard through the deployment-host resolver adapter: a
// delegation or an unfinished alias chain on either family refuses before any
// target probe or config upload, while a CNAME-backed A-only target whose
// AAAA family is proven NODATA still installs and keeps its hostname.
func TestXrayInstall_RefusesNonTerminalFamilyAnswerBeforeUpload(t *testing.T) {
	const target = "family-proof.example.net"

	t.Run("AAAA delegation refuses before upload and dials nothing", func(t *testing.T) {
		mockSSH := &dnsAnsweringSSH{
			mockXraySSHClient: newMockXraySSHClient(),
			replies: deploymentDNSReplies(target,
				surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
				surfaceHostVerboseReply(target, "AAAA", "NOERROR", nil, []string{surfaceDNSNS("example.net")}), 0),
		}
		oldCfg := setupInitialXrayConfig(t, "d5555555-2222-4333-8444-555555555555")
		server, dialed, err := installWithDeploymentDNS(t, 973, oldCfg, map[string]any{
			"port": 8443,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8443",
				ServerName: target,
				Flow:       "xtls-rprx-vision",
			},
		}, mockSSH, nil, nil)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a delegated AAAA query", err)
		}
		for _, want := range []string{"IPv6 (AAAA)", "delegation (NS)"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if cmds := strings.Join(mockSSH.issuedDNSCommands(), "\n"); !strings.Contains(cmds, "-t AAAA") || !strings.Contains(cmds, "-t A '") {
			t.Fatalf("DNS commands = %q, want both family lookups issued", cmds)
		}
		if len(dialed()) != 0 {
			t.Fatalf("dialed %v, want no probe of a non-terminal family answer", dialed())
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, oldCfg, server)
	})

	t.Run("A delegation refuses even when AAAA answered", func(t *testing.T) {
		mockSSH := &dnsAnsweringSSH{
			mockXraySSHClient: newMockXraySSHClient(),
			replies: deploymentDNSReplies(target,
				surfaceHostVerboseReply(target, "A", "NOERROR", nil, []string{surfaceDNSNS("example.net")}), 0,
				surfaceHostVerboseReply(target, "AAAA", "NOERROR", []string{surfaceDNSRecord(target, "AAAA", "2001:db8::20")}, nil), 0),
		}
		oldCfg := setupInitialXrayConfig(t, "d6666666-2222-4333-8444-555555555555")
		server, dialed, err := installWithDeploymentDNS(t, 974, oldCfg, map[string]any{
			"port": 8443,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8443",
				ServerName: target,
				Flow:       "xtls-rprx-vision",
			},
		}, mockSSH, nil, nil)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for a delegated A query", err)
		}
		for _, want := range []string{"IPv4 (A)", "delegation (NS)"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if len(dialed()) != 0 {
			t.Fatalf("dialed %v, want no probe of a non-terminal family answer", dialed())
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, oldCfg, server)
	})

	t.Run("alias chain without a terminal answer refuses before upload", func(t *testing.T) {
		mockSSH := &dnsAnsweringSSH{
			mockXraySSHClient: newMockXraySSHClient(),
			replies: deploymentDNSReplies(target,
				surfaceHostVerboseReply(target, "A", "NOERROR", []string{surfaceDNSRecord(target, "A", "192.0.2.9")}, nil), 0,
				surfaceHostVerboseReply(target, "AAAA", "NOERROR",
					[]string{surfaceDNSRecord(target, "CNAME", "origin.example.net.")}, nil), 0),
		}
		oldCfg := setupInitialXrayConfig(t, "d7777777-2222-4333-8444-555555555555")
		server, dialed, err := installWithDeploymentDNS(t, 975, oldCfg, map[string]any{
			"port": 8443,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8443",
				ServerName: target,
				Flow:       "xtls-rprx-vision",
			},
		}, mockSSH, nil, nil)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation for an unfinished alias chain", err)
		}
		for _, want := range []string{"IPv6 (AAAA)", "alias chain has no terminal answer"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if len(dialed()) != 0 {
			t.Fatalf("dialed %v, want no probe of an unfinished alias chain", dialed())
		}
		assertInstallUnmutated(t, mockSSH.mockXraySSHClient, oldCfg, server)
	})

	t.Run("CNAME-backed A-only target with proven AAAA NODATA installs", func(t *testing.T) {
		mockSSH := &dnsAnsweringSSH{
			mockXraySSHClient: newMockXraySSHClient(),
			replies: deploymentDNSReplies(target,
				surfaceHostVerboseReply(target, "A", "NOERROR", []string{
					surfaceDNSRecord(target, "CNAME", "origin.example.net."),
					surfaceDNSRecord("origin.example.net", "A", "192.0.2.9"),
				}, nil), 0,
				surfaceHostVerboseReply(target, "AAAA", "NOERROR",
					[]string{surfaceDNSRecord(target, "CNAME", "origin.example.net.")}, []string{surfaceDNSSOA("example.net")}), 0),
		}
		oldCfg := setupInitialXrayConfig(t, "d8888888-2222-4333-8444-555555555555")
		cert, rootCAs := revalidationTestCertificate(t, target)
		good := startRevalidationTLSServer(t, cert, nil)
		_, dialed, err := installWithDeploymentDNS(t, 976, oldCfg, map[string]any{
			"port": 8443,
			"vless_options": &models.VLESSInstallOptions{
				Port:       "8443",
				ServerName: target,
				Flow:       "xtls-rprx-vision",
			},
		}, mockSSH, map[string]string{"192.0.2.9": good}, rootCAs)
		if err != nil {
			t.Fatalf("Install (CNAME-backed A-only target): %v", err)
		}
		if got := strings.Join(dialed(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the aliased A endpoint", got)
		}
		if n := mockSSH.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want the single replacement config upload", n)
		}
		uploaded, ok := mockSSH.files[XrayConfigPath]
		if !ok {
			t.Fatal("config was not uploaded")
		}
		parsed := mustParseXrayConfig(t, uploaded)
		reality := parsed.Inbounds[0].StreamSettings.RealitySettings
		if reality.Dest != target+":443" {
			t.Fatalf("dest = %q, want the hostname %q (never an IP)", reality.Dest, target+":443")
		}
		if len(reality.ServerNames) != 1 || reality.ServerNames[0] != target {
			t.Fatalf("serverNames = %v, want [%s]", reality.ServerNames, target)
		}
	})
}
