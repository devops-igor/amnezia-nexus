package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// A server the panel advertises by hostname can resolve to either family, and
// the panel does not resolve it, so a publication for one family cannot be shown
// to serve the endpoint: an AAAA-only name with an IPv4-only publication is an
// unusable advertised endpoint, and the reverse has the same error. The install
// must refuse before the handler persists anything, for a record that was absent
// and for a stale one, while the publication serving both families still
// installs. The hostname's family is a fixture premise; no DNS query, network or
// Docker is performed. Real router, real manager, disposable SQLite read back
// after the request.
func TestInstallProtocolHandlerDoesNotPublishUnverifiedHostnameAddress(t *testing.T) {
	const port = "55424"
	cases := []struct {
		name      string
		host      string
		published string
		protocols map[string]any
		status    int
		code      string
	}{
		{
			name:      "aaaa_only_hostname_with_ipv4_only_publication",
			host:      "aaaa-only.vpn.example.com",
			published: `{"55424/udp":[{"HostIp":"0.0.0.0","HostPort":"55424"}]}`,
			protocols: map[string]any{"other": "retained"},
			status:    http.StatusConflict,
			code:      "install_address_unverified",
		},
		{
			name:      "a_only_hostname_with_ipv6_only_publication",
			host:      "a-only.vpn.example.com",
			published: `{"55424/udp":[{"HostIp":"::","HostPort":"55424"}]}`,
			protocols: map[string]any{"awg": map[string]any{"port": "55424"}},
			status:    http.StatusConflict,
			code:      "install_address_unverified",
		},
		{
			name:      "hostname_with_both_family_wildcards_installs",
			host:      "vpn.example.com",
			published: `{"55424/udp":[{"HostIp":"0.0.0.0","HostPort":"55424"},{"HostIp":"::","HostPort":"55424"}]}`,
			protocols: map[string]any{"other": "retained"},
			status:    http.StatusOK,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := awgConvergedHostMock(awgInstalledHostConfig(t, port), tc.published)
			h, db, _ := setupTestHandlersWithMockSSH(t, mock)
			ctx := context.Background()

			serverID, err := db.CreateServer(ctx, &models.Server{
				Name:      "Unverified-Hostname-Server",
				Host:      tc.host,
				SSHUser:   "root",
				Protocols: tc.protocols,
			})
			if err != nil {
				t.Fatalf("failed to create server: %v", err)
			}
			before, err := json.Marshal(tc.protocols)
			if err != nil {
				t.Fatalf("marshal the record before the install: %v", err)
			}

			headerProtection := false
			status, resp, body := postInstallRequestThroughRouter(t, h, serverID, models.InstallProtocolRequest{
				Protocol:            "awg",
				Port:                port,
				AWGHeaderProtection: &headerProtection,
			})

			// The handler writes through the database, so this is the durable
			// record a later panel read sees, not the request-scoped copy.
			reloaded, err := db.GetServer(ctx, serverID)
			if err != nil {
				t.Fatalf("reload server after the install: %v", err)
			}
			awgMeta, recorded := reloaded.Protocols["awg"].(map[string]any)
			if status != tc.status {
				t.Fatalf("expected %d, got %d (body: %s)", tc.status, status, body)
			}
			if tc.status == http.StatusOK {
				if !recorded {
					t.Fatal("a publication serving both families did not record the installation")
				}
				if awgMeta["installed"] != true {
					t.Fatalf("recorded AWG installation is not marked installed: %v", awgMeta)
				}
				return
			}
			if resp.Error != tc.code {
				t.Fatalf("expected error code %q, got %q (body: %s)", tc.code, resp.Error, body)
			}
			if installed, _ := awgMeta["installed"].(bool); installed {
				t.Fatalf("an unverified publication promoted an installed AWG record: %v", awgMeta)
			}
			after, err := json.Marshal(reloaded.Protocols)
			if err != nil {
				t.Fatalf("marshal the record after the install: %v", err)
			}
			if string(after) != string(before) {
				t.Fatalf("refused install rewrote the stored protocols: got %s, want %s", after, before)
			}
			for _, want := range []string{port, "both IPv4 and IPv6"} {
				if !strings.Contains(resp.Detail, want) {
					t.Errorf("refusal does not name %q: %q", want, resp.Detail)
				}
			}
			for _, offered := range []string{"Config view", "install it again"} {
				if strings.Contains(resp.Detail, offered) {
					t.Errorf("unverified-coverage refusal offers %q, which cannot change the host publication: %q", offered, resp.Detail)
				}
			}
			if strings.Contains(resp.Detail, "***") {
				t.Errorf("the sanitizer redacted part of the detail: %q", resp.Detail)
			}
		})
	}
}
