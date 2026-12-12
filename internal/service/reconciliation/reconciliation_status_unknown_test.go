package reconciliation

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager"
	naivemanager "github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	xraymanager "github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// statusProbeTransportErrorClient is an SSH client whose privileged
// container-state probe always fails the way a dropped session does.
type statusProbeTransportErrorClient struct {
	ssh.SSHClient // never called: the container-state probe is the only remote operation here
	mu            sync.Mutex
	probes        int
}

func (c *statusProbeTransportErrorClient) RunSudoCommand(_ context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "docker ps --filter name=") && !strings.Contains(cmd, "docker ps -a") {
		c.mu.Lock()
		c.probes++
		c.mu.Unlock()
		return "", "", -1, errors.New("ssh: connection reset by peer")
	}
	return "", "", 1, errors.New("unexpected command in the status-probe fixture")
}

func (c *statusProbeTransportErrorClient) probeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.probes
}

// DownloadFile and DownloadSudoFile answer the legacy-peer adoption path this
// fixture reaches through CleanupStaleProtocols: it reads each protocol's client
// list, which is a file download. The test subject is the container-state probe,
// so a download is reported as unavailable rather than served.
func (c *statusProbeTransportErrorClient) DownloadFile(context.Context, string) ([]byte, error) {
	return nil, errors.New("unexpected download in the status-probe fixture")
}

func (c *statusProbeTransportErrorClient) DownloadSudoFile(context.Context, string) ([]byte, error) {
	return nil, errors.New("unexpected download in the status-probe fixture")
}

type statusProbePool struct{ client ssh.SSHClient }

func (p *statusProbePool) Get(context.Context, *models.Server) (ssh.SSHClient, error) {
	return p.client, nil
}

// TestReconciliationPhase2RefusesDeleteWhenStatusProbeIsUnknown drives phase 2
// through the real Xray and Naive managers.
//
// Reconciliation removes a protocol when the remote container is gone, so the
// difference between "not running" and "could not ask" decides whether a live
// protocol is deleted. The managers report a failed probe as an error; phase 2
// must keep the record on that answer. The probe counter proves the phase really
// asked the host, so the preservation assertion is not passing because phase 2
// was skipped.
func TestReconciliationPhase2RefusesDeleteWhenStatusProbeIsUnknown(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	protocols := []string{"vless", "naive"}
	serverProtocols := make(map[string]any, len(protocols))
	for _, proto := range protocols {
		serverProtocols[proto] = map[string]any{"port": 443}
	}

	sID, err := db.CreateServer(ctx, &models.Server{
		Name:      "Unknown-Status-Server",
		Host:      "192.0.2.30",
		SSHPort:   22,
		Protocols: serverProtocols,
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	uID, err := db.CreateUser(ctx, &models.User{Username: "status-unknown-user", Role: models.RoleUser})
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}
	for _, proto := range protocols {
		if _, err := db.CreateConnection(ctx, &models.UserConnection{
			ID:        "conn-" + proto,
			UserID:    uID,
			ServerID:  sID,
			Protocol:  proto,
			ClientID:  "cid-" + proto,
			Name:      "u_" + proto,
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("failed to create %s connection: %v", proto, err)
		}
	}

	client := &statusProbeTransportErrorClient{}
	pool := &statusProbePool{client: client}
	registry := manager.NewRegistry()
	registry.Register(xraymanager.NewXrayManager(pool))
	registry.Register(naivemanager.NewNaiveManager(pool))

	if err := New(db, registry).CleanupStaleProtocols(ctx); err != nil {
		t.Fatalf("CleanupStaleProtocols failed: %v", err)
	}

	if got := client.probeCount(); got < len(protocols) {
		t.Fatalf("phase 2 probed the host %d times for %d protocols: the preservation assertion below would be vacuous", got, len(protocols))
	}

	conns, err := db.GetConnectionsByServerID(ctx, sID)
	if err != nil {
		t.Fatalf("failed to read connections: %v", err)
	}
	if len(conns) != len(protocols) {
		t.Errorf("an unknown container state deleted %d of %d connections; reconciliation may act only on an observed absence", len(protocols)-len(conns), len(protocols))
	}

	srv, err := db.GetServer(ctx, sID)
	if err != nil {
		t.Fatalf("failed to read server: %v", err)
	}
	for _, proto := range protocols {
		if _, ok := srv.Protocols[proto]; !ok {
			t.Errorf("%s was removed from server.Protocols on an unknown container state", proto)
		}
	}
}
