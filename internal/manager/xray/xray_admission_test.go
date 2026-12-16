package xray

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// mockConfigDirListing answers the manager's config-directory listing from the
// mock host's file map, so a fixture's retained config directory is exactly the
// files it stored. It reports whether cmd was that listing.
func mockConfigDirListing(cmd string, files map[string][]byte) (string, bool) {
	if !strings.HasPrefix(cmd, "if [ -d '") || !strings.Contains(cmd, "ls -A") {
		return "", false
	}
	dir := strings.TrimPrefix(cmd, "if [ -d '")
	if i := strings.Index(dir, "'"); i >= 0 {
		dir = dir[:i]
	}
	prefix := dir + "/"
	var names []string
	for path := range files {
		rest, ok := strings.CutPrefix(path, prefix)
		if !ok || rest == "" || strings.Contains(rest, "/") {
			continue
		}
		names = append(names, rest)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "", true
	}
	return strings.Join(names, "\n") + "\n", true
}

func TestXrayManager_InstallFailsClosedOnMalformedOrUncertainConfig(t *testing.T) {
	ctx := context.Background()

	t.Run("Malformed JSON config fails closed", func(t *testing.T) {
		mockSSH := newMockXraySSHClient()
		malformed := []byte(`{"inbounds": [{"settings": {"clients": [{"id": "abc"}]`) // truncated JSON
		mockSSH.files[XrayConfigPath] = malformed

		mgr := newTestXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
		server := &models.Server{ID: 1, Host: "192.0.2.1"}

		err := mgr.Install(ctx, server, map[string]any{"port": 443})
		if err == nil {
			t.Fatalf("expected Install to fail closed on malformed config, got nil error")
		}
		if !strings.Contains(err.Error(), "unsupported retained Xray configuration") || !strings.Contains(err.Error(), "not valid JSON") {
			t.Errorf("expected the admission refusal to name the malformed configuration, got: %v", err)
		}
		// Verify file was NOT overwritten with fresh credentials
		if string(mockSSH.files[XrayConfigPath]) != string(malformed) {
			t.Errorf("malformed config was overwritten despite failure!")
		}
	})

	t.Run("Missing reality private key fails closed", func(t *testing.T) {
		mockSSH := newMockXraySSHClient()
		noKey := mutateConfigJSON(t, managedTemplateConfig(t, "example.com", nil), func(doc map[string]any) {
			for _, reality := range inboundRealityMaps(t, doc) {
				delete(reality, "privateKey")
			}
		})
		mockSSH.files[XrayConfigPath] = noKey

		mgr := newTestXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
		server := &models.Server{ID: 1, Host: "192.0.2.1"}

		err := mgr.Install(ctx, server, map[string]any{"port": 443})
		if err == nil {
			t.Fatalf("expected Install to fail closed on missing private key, got nil error")
		}
		if !strings.Contains(err.Error(), "privateKey") {
			t.Errorf("expected error to mention the missing private key field, got: %v", err)
		}
		if string(mockSSH.files[XrayConfigPath]) != string(noKey) {
			t.Errorf("config missing private key was overwritten despite failure")
		}
	})
}
