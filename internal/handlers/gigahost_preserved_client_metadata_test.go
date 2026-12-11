package handlers

import (
	"context"
	"errors"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// awgClientOnlyValue returns one client-only parameter from every container the
// stored record carries parameters in, and fails when the containers disagree so
// a value present in only one of them cannot be reported as preserved.
func awgClientOnlyValue(t *testing.T, label string, meta map[string]any, key string) string {
	t.Helper()
	value := ""
	first := true
	for name, container := range awgStoredParameterMaps(meta) {
		got, _ := container[key].(string)
		if first {
			value, first = got, false
			continue
		}
		if got != value {
			t.Fatalf("%s: %q is %q in one container and %q in %s; the record disagrees with itself", label, key, value, got, name)
		}
	}
	return value
}

// A successful preserved adoption must not erase the client-only configuration a
// fresh install generated.
//
// Preserved adoption inspects the installation already on the host and refreshes
// the stored record from it. The saved server configuration cannot carry the
// client-only material — the I1-I5 mimicry blobs and the content padding
// addition are written only to clients — so rebuilding the record from that
// configuration replaces live client settings with nothing, while the same
// request still answers success and still records the server as installed.
//
// This drives the real Hosting install caller and the real AWG manager twice over
// one covering publication, with no metadata seeded between the calls: the first
// call is the fresh install that generates and durably stores the client-only
// values, and the second is the valid retry that reuses the same server row.
func TestHostingPreservedRetryKeepsClientOnlyMetadata(t *testing.T) {
	const port = "55424"
	clientOnlyKeys := []string{"i1", "content_padding_addition"}

	cases := []struct {
		name        string
		publishedIP string
		wantRefusal bool
	}{
		{name: "covering_binding_keeps_client_only", publishedIP: "0.0.0.0"},
		{name: "wrong_binding_still_refuses", publishedIP: "127.0.0.1", wantRefusal: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, db, _ := setupTestHandlersWithMockSSH(t, awgDeployRetryHostMock(tc.publishedIP))
			ctx := context.Background()

			id, err := db.CreateServer(ctx, &models.Server{
				Name:      "Preserved-Client-Only-Server",
				Host:      "198.51.100.93",
				SSHUser:   "root",
				Protocols: map[string]any{"other": "retained"},
			})
			if err != nil {
				t.Fatalf("create the server: %v", err)
			}
			req := GigahostDeployRequest{
				OrderID:  "ord_preserved_client_only",
				Protocol: models.ProtocolAWG,
				Port:     port,
			}

			reload := func(attempt int) *models.Server {
				t.Helper()
				reloaded, err := db.GetServer(ctx, id)
				if err != nil || reloaded == nil {
					t.Fatalf("attempt %d: reload the server: %v", attempt, err)
				}
				return reloaded
			}

			// First attempt: the fresh installation.
			server := reload(1)
			_, firstErr := h.installDeployProtocol(ctx, server, req)
			if tc.wantRefusal {
				if !errors.Is(firstErr, awg.ErrAWGInstallAddressNotPublished) {
					t.Fatalf("first attempt error = %v, want the typed endpoint refusal", firstErr)
				}
				if meta, recorded := reload(1).Protocols["awg"].(map[string]any); recorded && meta["installed"] == true {
					t.Fatalf("first attempt recorded the refused publication as installed: %v", meta)
				}
				return
			}
			if firstErr != nil {
				t.Fatalf("first attempt failed: %v", firstErr)
			}

			first := reload(1)
			firstMeta, ok := first.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatalf("the first attempt stored no AWG record: %v", first.Protocols)
			}
			// Guard the fixture: the fresh install must durably provide the
			// client-only values, or retaining them proves nothing.
			generated := make(map[string]string, len(clientOnlyKeys))
			for _, key := range clientOnlyKeys {
				value := awgClientOnlyValue(t, "after the first attempt", firstMeta, key)
				if value == "" {
					t.Fatalf("fixture: the first attempt stored no %q: %v", key, firstMeta)
				}
				generated[key] = value
			}
			publicKey, _ := firstMeta["public_key"].(string)
			if publicKey == "" {
				t.Fatalf("fixture: the first attempt stored no public key: %v", firstMeta)
			}

			// Second attempt: the valid retry over the same covering binding,
			// with nothing seeded between the calls.
			_, secondErr := h.installDeployProtocol(ctx, reload(2), req)
			if secondErr != nil {
				t.Fatalf("the valid retry failed: %v", secondErr)
			}

			second := reload(2)
			secondMeta, ok := second.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatalf("the retry left no AWG record: %v", second.Protocols)
			}
			for _, key := range clientOnlyKeys {
				if got := awgClientOnlyValue(t, "after the retry", secondMeta, key); got != generated[key] {
					t.Errorf("the retry changed client-only %q from %q to %q", key, generated[key], got)
				}
			}
			if got, _ := secondMeta["public_key"].(string); got != publicKey {
				t.Errorf("the retry changed the installation identity from %q to %q", publicKey, got)
			}
			if secondMeta["installed"] != true {
				t.Errorf("the retry did not leave the record installed: %v", secondMeta)
			}
			if second.Protocols["other"] != "retained" {
				t.Error("the retry dropped an unrelated protocol record")
			}
		})
	}
}
