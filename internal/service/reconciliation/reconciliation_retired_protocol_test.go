package reconciliation

import (
	"context"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestReconcilerKeepsUnmanagedProtocolRowsAndStillPrunesStaleOnes pins the two
// directions of startup reconciliation once a protocol has been retired:
//
//   - a stored row naming a protocol no manager claims (a capability this build
//     no longer serves) is history and must survive, together with its
//     connections;
//   - the same pass must still remove a genuinely stale row whose manager reports
//     the container is gone, so "preserved" cannot mean "cleanup stopped running".
func TestReconcilerKeepsUnmanagedProtocolRowsAndStillPrunesStaleOnes(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()

	serverID, err := db.CreateServer(ctx, &models.Server{
		Name:    "retired-and-stale",
		Host:    "10.0.0.61",
		SSHPort: 22,
		Protocols: map[string]any{
			"retired": map[string]any{"port": 53},
			"stale":   map[string]any{"port": 444},
		},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	userID, err := db.CreateUser(ctx, &models.User{Username: "retired_user", Role: models.RoleUser})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	for _, proto := range []string{"retired", "stale"} {
		if _, err := db.CreateConnection(ctx, &models.UserConnection{
			ID:        "conn-" + proto,
			UserID:    userID,
			ServerID:  serverID,
			Protocol:  proto,
			ClientID:  "cid-" + proto,
			Name:      "u_" + proto,
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("CreateConnection(%s): %v", proto, err)
		}
	}

	reg := newMockRegistry()
	// Only the stale protocol has a manager in this fixture.
	reg.Register(&mockStatusProtocolManager{proto: "stale", containerExists: false})

	if err := New(db, reg).CleanupStaleProtocols(ctx); err != nil {
		t.Fatalf("CleanupStaleProtocols failed: %v", err)
	}

	conns, err := db.GetConnectionsByServerID(ctx, serverID)
	if err != nil {
		t.Fatalf("GetConnectionsByServerID: %v", err)
	}
	kept := make(map[string]bool, len(conns))
	for _, c := range conns {
		kept[c.ID] = true
	}
	if !kept["conn-retired"] {
		t.Errorf("a connection of an unmanaged protocol was deleted; a stored row is history, not staleness")
	}
	if kept["conn-stale"] {
		t.Errorf("the genuinely stale protocol's connection survived; cleanup must still prune")
	}

	srv, err := db.GetServer(ctx, serverID)
	if err != nil || srv == nil {
		t.Fatalf("GetServer: srv=%v err=%v", srv, err)
	}
	if _, ok := srv.Protocols["retired"]; !ok {
		t.Errorf("an unmanaged protocol row was removed by reconciliation")
	}
	if _, ok := srv.Protocols["stale"]; ok {
		t.Errorf("a stale protocol row survived; cleanup must still prune")
	}
}
