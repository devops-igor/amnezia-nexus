package database

import (
	"context"
	"slices"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestReadScanInfrastructureIncludesManagedPopulations(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := t.Context()
	server := &models.Server{Name: "scan-managed", Host: "managed.example.test", SSHPort: 22, SSHUser: "fixture"}
	id, err := db.CreateServer(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := &models.BackendTunnel{ServerID: id, InterfaceName: "scan-fixture", Endpoint: "[2001:db8::2]:51820", DisableReason: models.DisableReasonAdmin}
	if _, err := db.CreateBackendTunnel(ctx, tunnel); err != nil {
		t.Fatal(err)
	}
	order := seedLedgerRow(t, db) // Not associated with the registered server.
	order.AssignedIP = "192.0.2.12"
	if err := db.UpdateGigahostOrder(ctx, &order); err != nil {
		t.Fatal(err)
	}
	hosts, err := db.ReadScanInfrastructure(ctx, 4)
	want := []string{order.AssignedIP, tunnel.Endpoint, server.Host}
	slices.Sort(want)
	slices.Sort(hosts)
	if err != nil || !slices.Equal(hosts, want) {
		t.Fatalf("managed inventory=%v err=%v; want %v", hosts, err, want)
	}
	if hosts, err := db.ReadScanInfrastructure(ctx, 2); err != nil || len(hosts) != 2 {
		t.Fatalf("bounded inventory did not stop at limit: hosts=%v err=%v", hosts, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if hosts, err := db.ReadScanInfrastructure(canceled, 4); err == nil || hosts != nil {
		t.Fatalf("canceled inventory read must not report a complete snapshot: %v, %v", hosts, err)
	}
}
