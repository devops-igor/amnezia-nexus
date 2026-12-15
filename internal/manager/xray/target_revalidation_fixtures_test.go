package xray

import (
	"context"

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

// tcpEndpointScope is the endpoint scope of a plain tcp REALITY listener that
// reaches both address families, for tests that exercise the proof directly.
func tcpEndpointScope(target string) RealityEndpointScope {
	return RealityEndpointScope{Target: target, Networks: []RealityDialNetwork{RealityDialTCP}}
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
