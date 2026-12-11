package awg

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// awgPublishedReads counts how often a host was asked for the Docker
// publication of an AWG container: the endpoint proof every path that reports an
// installation as complete must reach.
func awgPublishedReads(commands []string) int {
	reads := 0
	for _, cmd := range commands {
		if strings.Contains(cmd, "NetworkSettings.Ports") {
			reads++
		}
	}
	return reads
}

// A Docker publication that does not serve the address the panel advertises is
// refused by the fresh path, and repeating the same unchanged request must not
// turn that refusal into an installed server. The preserved path adopts the
// installation the refused attempt left behind, so it has to take the same
// endpoint proof instead of reporting the container as complete on its saved and
// running configuration alone.
//
// Each case drives the real manager against a stateful host: the first attempt
// provisions a container and is refused at the publication check, then the same
// request runs again against the unchanged host (and, for the preserved cases,
// reaches the adoption path).
func TestAWGRefusedPublicationIsRefusedOnEveryAttempt(t *testing.T) {
	cases := []struct {
		name        string
		publishedIP string
		preserve    bool
		wantRefusal bool
	}{
		{"ordinary_wrong_binding", "127.0.0.1", false, true},
		{"preserved_wrong_binding", "127.0.0.1", true, true},
		{"preserved_covering_binding", "0.0.0.0", true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newRework4Host(t, "missing")
			host.publishedHostIP = tc.publishedIP
			mgr := NewAWGManager(&testAWGSSHProvider{client: host})
			server := &models.Server{ID: 851, Host: "198.51.100.81", Protocols: map[string]any{"other": "retained"}}
			params := map[string]any{"port": "51820"}
			if tc.preserve {
				params["preserve_containers"] = true
				params["preserve_identity"] = true
				params["reconcile"] = true
			}
			ctx := context.Background()

			checkAttempt := func(attempt string, from int, err error) {
				t.Helper()
				if tc.wantRefusal {
					if !errors.Is(err, ErrAWGInstallAddressNotPublished) {
						t.Errorf("%s: error = %v, want the typed endpoint refusal", attempt, err)
					}
					if promoted, ok := server.Protocols["awg"]; ok {
						t.Errorf("%s: refused attempt promoted installed metadata: %v", attempt, promoted)
					}
				} else {
					if err != nil {
						t.Errorf("%s: covering publication failed: %v", attempt, err)
					} else if meta, ok := server.Protocols["awg"].(map[string]any); !ok || len(meta) == 0 {
						t.Errorf("%s: covering publication published no AWG metadata", attempt)
					} else if meta["port"] != "51820" {
						t.Errorf("%s: published port %v, want the verified 51820", attempt, meta["port"])
					}
				}
				if reads := awgPublishedReads(awgCommandsSince(host, from)); reads != 1 {
					t.Errorf("%s: read the Docker publication %d times, want exactly one shared proof", attempt, reads)
				}
			}

			from := len(host.commands)
			checkAttempt("fresh attempt", from, mgr.Install(ctx, server, params))
			if host.config == "" || host.status != "running" {
				t.Fatal("the first attempt left no running installation for the retry to encounter")
			}

			saved := host.config
			from = len(host.commands)
			checkAttempt("unchanged retry", from, mgr.Install(ctx, server, params))
			if host.config != saved {
				t.Fatal("the retry rewrote the saved installation")
			}
			if server.Protocols["other"] != "retained" {
				t.Fatal("the retry changed an unrelated protocol record")
			}
			awgAssertNoForbiddenCommands(t, awgCommandsSince(host, from))
		})
	}
}

// The adoption path is not only reached by a retry after a refusal. A preserved
// install that finds a covering publication still adopts the installation
// without re-provisioning it, so the added proof must not make a valid retry
// destructive.
func TestAWGPreservedRetryAdoptsCoveringPublicationWithoutRebuilding(t *testing.T) {
	host := newRework4Host(t, "missing")
	mgr := NewAWGManager(&testAWGSSHProvider{client: host})
	server := &models.Server{ID: 852, Host: "198.51.100.82", Protocols: map[string]any{"other": "retained"}}
	params := map[string]any{"port": "51820", "preserve_containers": true, "preserve_identity": true, "reconcile": true}
	ctx := context.Background()

	if err := mgr.Install(ctx, server, params); err != nil {
		t.Fatalf("fresh attempt: %v", err)
	}
	first, ok := server.Protocols["awg"].(map[string]any)
	if !ok {
		t.Fatal("fresh attempt published no AWG metadata")
	}
	saved, publicKey := host.config, first["public_key"]

	from := len(host.commands)
	if err := mgr.Install(ctx, server, params); err != nil {
		t.Fatalf("preserved retry: %v", err)
	}
	if host.config != saved {
		t.Fatal("preserved retry replaced the saved installation")
	}
	second, ok := server.Protocols["awg"].(map[string]any)
	if !ok || second["public_key"] != publicKey {
		t.Fatalf("preserved retry changed the installation identity: %v", server.Protocols["awg"])
	}
	if reads := awgPublishedReads(awgCommandsSince(host, from)); reads != 1 {
		t.Fatalf("preserved retry read the Docker publication %d times, want exactly one", reads)
	}
	awgAssertNoForbiddenCommands(t, awgCommandsSince(host, from))
}
