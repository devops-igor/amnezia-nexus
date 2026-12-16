package xray

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// These fixture constructors stub the pre-apply target revalidation. Existing
// install, recovery and readiness tests use a mock SSH client that has no
// deployment tunnel, and their subject is the configuration/rollback path
// rather than revalidation. The revalidation behaviour itself, including the
// real scanner probe against a controlled TLS endpoint and rollback after a
// failed readiness check, is covered by xray_target_revalidation_test.go.

func noTargetRevalidation(context.Context, ssh.SSHClient, string, RealityEndpointScope, *models.VLESSTargetScanEvidence) error {
	return nil
}

// targetScope is the probe scope of the one selected managed target.
func targetScope(target string) RealityEndpointScope {
	return RealityEndpointScope{Target: target}
}

func newTestXrayManager(pool SSHProvider) *XrayManager {
	mgr := NewXrayManager(pool)
	mgr.SetTargetRevalidator(noTargetRevalidation)
	return mgr
}

func newTestXrayManagerWithServerLocks(pool SSHProvider, locks *awg.ServerLockRegistry) *XrayManager {
	mgr := NewXrayManagerWithServerLocks(pool, locks)
	mgr.SetTargetRevalidator(noTargetRevalidation)
	return mgr
}

// managedTemplateConfig renders the complete known managed two-listener
// template for one SNI and client list, the shape install admits as a managed
// retarget target.
func managedTemplateConfig(t *testing.T, sni string, clients []XrayClient) []byte {
	t.Helper()
	if clients == nil {
		clients = []XrayClient{}
	}
	key, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	cfg, err := RenderXrayConfig(8443, managedCompanionPort, sni, sni+":443", key, []string{"0123456789abcdef"}, clients)
	if err != nil {
		t.Fatalf("RenderXrayConfig: %v", err)
	}
	return cfg
}

// mutateConfigJSON decodes a fixture into a generic JSON document, lets the
// test change it, and re-encodes it so a negative retains the malformed state
// exactly as written.
func mutateConfigJSON(t *testing.T, raw []byte, mutate func(doc map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	mutate(doc)
	mutated, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return mutated
}

// mustParseXrayConfig parses a configuration fixture and fails the test when it
// cannot be decoded.
func mustParseXrayConfig(t *testing.T, data []byte) *XrayConfig {
	t.Helper()
	cfg, err := ParseXrayConfig(data)
	if err != nil {
		t.Fatalf("ParseXrayConfig: %v", err)
	}
	return cfg
}

// firstInboundReality returns the generic JSON maps of a fixture's managed
// listeners so a test can alter one listener's exact retained shape.
func inboundRealityMaps(t *testing.T, doc map[string]any) []map[string]any {
	t.Helper()
	rawInbounds, ok := doc["inbounds"].([]any)
	if !ok || len(rawInbounds) == 0 {
		t.Fatalf("fixture has no inbounds list: %#v", doc["inbounds"])
	}
	realities := make([]map[string]any, 0, len(rawInbounds))
	for i, raw := range rawInbounds {
		inbound, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("fixture inbound %d is not an object", i)
		}
		stream, ok := inbound["streamSettings"].(map[string]any)
		if !ok {
			t.Fatalf("fixture inbound %d has no streamSettings", i)
		}
		reality, ok := stream["realitySettings"].(map[string]any)
		if !ok {
			t.Fatalf("fixture inbound %d has no realitySettings", i)
		}
		realities = append(realities, reality)
	}
	return realities
}
