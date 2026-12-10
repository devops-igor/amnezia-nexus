package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// awgVerifiedHostConfig renders the configuration an installed AWG container
// holds for one header-protection choice, using generated profile values so it
// is a configuration the install intent check accepts.
func awgVerifiedHostConfig(t *testing.T, port string, headerProtection bool) string {
	t.Helper()
	privateKey, _, err := awg.GenerateWGKeypair()
	if err != nil {
		t.Fatalf("generate a server identity: %v", err)
	}
	params, err := awg.GenerateAWGParams("standard", headerProtection)
	if err != nil {
		t.Fatalf("generate profile parameters: %v", err)
	}
	return awg.RenderServerConfig(privateKey, "10.8.1.1", "24", port, "1280", params, nil)
}

// awgStoredParameterMaps returns the maps a stored AWG record carries parameters
// in: the record itself and the two nested maps consumers read.
func awgStoredParameterMaps(meta map[string]any) map[string]map[string]any {
	containers := map[string]map[string]any{"record": meta}
	for _, key := range []string{"awg_params", "params"} {
		if nested, ok := meta[key].(map[string]any); ok && nested != nil {
			containers[key] = nested
		}
	}
	return containers
}

// A reconciled install repeats against an installation whose parameters the
// panel's readers resolve under more than one stored spelling. The refresh must
// make every one of those spellings describe the verified installation — or
// remove it when the configuration does not carry the parameter — because the
// record this handler persists is what reachability, backend attachment and
// device rendering read after a durable reload.
//
// The case is real: stored records, backups and restored protocol maps carry the
// shipped legacy spellings (hpkey, headerprotectionkey, listenport,
// randomtrailers), and the readers normalize case and separators, so a refresh
// that only rewrites the canonical spelling leaves a stale value every consumer
// still selects.
func TestInstallRepeatRefreshesEveryStoredParameterSpelling(t *testing.T) {
	const port = "55424"
	headerProtectionSpellings := []string{
		"header_protection_key",
		"HeaderProtectionKey",
		"hpkey",
		"headerprotectionkey",
		"header-protection-key",
	}
	// A 32-byte value under every stale spelling: the readers decode it, so a
	// surviving alias is a wrong wire parameter rather than an unreadable one.
	staleKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))

	cases := []struct {
		name             string
		headerProtection bool
	}{
		{"verified_header_protection_enabled", true},
		{"verified_header_protection_disabled", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved := awgVerifiedHostConfig(t, port, tc.headerProtection)
			verified, _, err := awg.ParseServerConfig(saved)
			if err != nil {
				t.Fatalf("parse the installed configuration: %v", err)
			}
			wantKey := verified["header_protection_key"]
			if tc.headerProtection && wantKey == "" {
				t.Fatal("fixture: the enabled configuration carries no header-protection key")
			}
			if !tc.headerProtection && wantKey != "" {
				t.Fatal("fixture: the disabled configuration carries a header-protection key")
			}

			mock := awgConvergedHostMock(saved, `{"55424/udp":[{"HostIp":"0.0.0.0","HostPort":"55424"}]}`)
			h, db, _ := setupTestHandlersWithMockSSH(t, mock)
			ctx := context.Background()

			staleParams := func() map[string]any {
				params := map[string]any{"S1": "777", "init_packet_junk_size": "777"}
				for _, spelling := range headerProtectionSpellings {
					params[spelling] = staleKey
				}
				for key, blob := range map[string]string{"i1": "<b 0x01>", "i2": "<b 0x02>", "i3": "<b 0x03>", "i4": "<b 0x04>", "i5": "<b 0x05>"} {
					params[key] = blob
				}
				return params
			}
			record := staleParams()
			record["installed"] = true
			record["port"] = port
			record["awg_params"] = staleParams()
			record["params"] = staleParams()

			id, err := db.CreateServer(ctx, &models.Server{
				Name:      "Verified-Spelling-Fixture",
				Host:      "198.51.100.81",
				SSHUser:   "root",
				Protocols: map[string]any{"awg": record, "other": "retained"},
			})
			if err != nil {
				t.Fatalf("create the server: %v", err)
			}

			before, err := db.GetServer(ctx, id)
			if err != nil || before == nil {
				t.Fatalf("reload the fixture: %v", err)
			}
			beforeMeta := before.Protocols["awg"].(map[string]any)
			beforeContainers := awgStoredParameterMaps(beforeMeta)
			for name, container := range beforeContainers {
				for _, spelling := range headerProtectionSpellings {
					alone := map[string]any{spelling: container[spelling]}
					if got := health.ExtractHeaderProtectionKey(alone); got != staleKey {
						t.Fatalf("fixture: the real consumer does not resolve %q in %s before the request", spelling, name)
					}
				}
			}

			headerProtection := tc.headerProtection
			status, resp, body := postInstallRequestThroughRouter(t, h, id, models.InstallProtocolRequest{
				Protocol:            "awg",
				Port:                port,
				AWGHeaderProtection: &headerProtection,
			})
			if status != http.StatusOK {
				t.Fatalf("the matching repeat returned %d: %s", status, body)
			}
			if resp.Error != "" {
				t.Fatalf("the matching repeat reported %q: %s", resp.Error, body)
			}

			reloaded, err := db.GetServer(ctx, id)
			if err != nil || reloaded == nil {
				t.Fatalf("reload after the repeat: %v", err)
			}
			if reloaded.Protocols["other"] != "retained" {
				t.Fatal("the repeat dropped an unrelated protocol record")
			}
			if reloaded.Protocols["awg"].(map[string]any)["installed"] != true {
				t.Fatal("the repeat did not leave the record installed")
			}

			// The record the handler persisted must describe the installation
			// that was verified, as the panel's own reader resolves it.
			meta := reloaded.Protocols["awg"].(map[string]any)
			for name, container := range awgStoredParameterMaps(meta) {
				if got := health.ExtractHeaderProtectionKey(container); got != wantKey {
					t.Errorf("%s: the real consumer resolves header protection %q, want %q", name, got, wantKey)
				}
				for _, spelling := range headerProtectionSpellings {
					got, present := container[spelling]
					if !tc.headerProtection {
						if present {
							t.Errorf("%s: stale %q = %v survived although the configuration carries no header protection", name, spelling, got)
						}
						continue
					}
					if !present || got != wantKey {
						t.Errorf("%s: %q = %v, want the verified key", name, spelling, got)
					}
				}
				// Every obfuscation value the fixture seeded stale is refreshed
				// under the spelling it was stored as, and the canonical
				// spelling describes the verified installation too.
				for _, key := range []string{"init_packet_junk_size", "S1"} {
					want := verified["init_packet_junk_size"]
					if got, _ := container[key].(string); got != want {
						t.Errorf("%s: %q = %q, want the verified %q", name, key, got, want)
					}
				}
				// Client-only material cannot come from the saved
				// configuration, so the repeat must not touch it.
				for _, key := range []string{"i1", "i2", "i3", "i4", "i5"} {
					if container[key] != beforeContainers[name][key] {
						t.Errorf("%s: client-only %q was rewritten", name, key)
					}
				}
			}
		})
	}
}

// Port is one of the parameters the record carries, and the saved configuration
// spells it ListenPort while older records and decoders spell it listenport. A
// repeat must leave no alias carrying a different port than the verified one.
func TestInstallRepeatRefreshesStoredPortSpellings(t *testing.T) {
	const port = "55424"
	saved := awgVerifiedHostConfig(t, port, false)
	mock := awgConvergedHostMock(saved, `{"55424/udp":[{"HostIp":"0.0.0.0","HostPort":"55424"}]}`)
	h, db, _ := setupTestHandlersWithMockSSH(t, mock)
	ctx := context.Background()

	record := map[string]any{"installed": true, "port": port, "listenport": "51820", "ListenPort": "51820"}
	record["awg_params"] = map[string]any{"listenport": "51820"}
	id, err := db.CreateServer(ctx, &models.Server{
		Name:      "Verified-Port-Fixture",
		Host:      "198.51.100.82",
		SSHUser:   "root",
		Protocols: map[string]any{"awg": record},
	})
	if err != nil {
		t.Fatalf("create the server: %v", err)
	}

	if got := awg.AWGParamsFromMap(map[string]any{"ListenPort": "51820"}).Port; got != "51820" {
		t.Fatalf("fixture: the decoder does not resolve the listenport alias, got %q", got)
	}

	headerProtection := false
	status, resp, raw := postInstallRequestThroughRouter(t, h, id, models.InstallProtocolRequest{
		Protocol:            "awg",
		Port:                port,
		AWGHeaderProtection: &headerProtection,
	})
	if status != http.StatusOK {
		t.Fatalf("the matching repeat returned %d with %q: %s", status, resp.Error, raw)
	}

	reloaded, err := db.GetServer(ctx, id)
	if err != nil || reloaded == nil {
		t.Fatalf("reload after the repeat: %v", err)
	}
	meta := reloaded.Protocols["awg"].(map[string]any)
	for name, container := range awgStoredParameterMaps(meta) {
		for _, spelling := range []string{"port", "listenport", "ListenPort"} {
			if got, present := container[spelling]; present && got != port {
				t.Errorf("%s: %q = %v survived carrying a port the installation does not serve", name, spelling, got)
			}
		}
		if got := awg.AWGParamsFromMap(container).Port; got != port {
			t.Errorf("%s: the decoder resolves port %q, want the verified %q", name, got, port)
		}
	}
	if strings.TrimSpace(meta["awg_params"].(map[string]any)["listenport"].(string)) == "51820" {
		t.Error("the stale listenport alias survived")
	}
}
