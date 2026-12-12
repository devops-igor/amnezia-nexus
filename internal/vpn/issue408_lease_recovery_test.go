package vpn

// Issue #408 F408-10: a fresh issuance whose durable credential-binding write
// fails must not consume address capacity.
//
// The binding is written before the configuration can be returned, and a write
// failure therefore returns no config — that ordering is correct and stays. But
// the allocation step already leased an address for a key that is then
// discarded, and no durable row names that key, so nothing ever reclaims the
// lease: a later attempt mints a different key and can fail as exhausted while
// no client and no row holds the address. The failure exit must release the
// lease that attempt alone took, and existing allocations must be preserved.
//
// Every symbol here exists on the pre-fix head, so the identical file runs
// against it and fails on the leak assertion rather than on a missing symbol.

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ipam"
)

// leaseWriteFailureTrigger makes ONLY the durable credential-binding write fail,
// through the real store's own error path.
const leaseWriteFailureTrigger = `CREATE TRIGGER issue408_lease_write_failure
	BEFORE INSERT ON peer_credential_principals
	BEGIN SELECT RAISE(ABORT, 'injected credential write failure'); END;`

func TestFailedCredentialWriteDoesNotConsumeLeaseCapacity(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	// A bounded pool whose last usable address is the only one left free.
	svc := newIngressEngineService(t, db, func(c *models.VPNConfig) { c.SubnetCIDR = "10.100.0.0/29" })
	for i := 0; i < 4; i++ {
		createPeerForUser(t, svc, db, fmt.Sprintf("lease-control-%d", i))
	}
	if n := svc.ipam.AllocatedCount(); n != 4 {
		t.Fatalf("fixture needs four existing leases; got %d", n)
	}

	userID, err := db.CreateUser(ctx, &models.User{Username: "lease-retry", Role: "user", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := db.ExecContext(ctx, leaseWriteFailureTrigger); err != nil {
		t.Fatalf("install write-failure trigger: %v", err)
	}

	config, filename, err := svc.GenerateClientConfig(ctx, userID)
	if err == nil || !strings.Contains(err.Error(), "injected credential write failure") {
		t.Fatalf("expected the isolated binding write failure to fail issuance, got err=%v", err)
	}
	// Write-before-disclosure stays: no key material leaves on a failed write.
	if config != "" || filename != "" {
		t.Fatalf("failed issuance disclosed a configuration (%d bytes, filename %q)", len(config), filename)
	}
	// ...and it persisted no claimant either.
	if conns, err := db.GetConnectionsByUserID(ctx, userID); err != nil || len(conns) != 0 {
		t.Fatalf("failed issuance must not persist a claimant; rows=%d err=%v", len(conns), err)
	}
	// The failed attempt must not have consumed capacity.
	if n := svc.ipam.AllocatedCount(); n != 4 {
		t.Fatalf("a failed credential write stranded a lease no client or row holds: allocated=%d want=4", n)
	}

	// BOUNDED RETRY AFTER RECOVERY: the capacity is still there, so the same
	// valid user can be issued a profile once storage is healthy again.
	if _, err := db.ExecContext(ctx, `DROP TRIGGER issue408_lease_write_failure`); err != nil {
		t.Fatalf("remove write-failure trigger: %v", err)
	}
	config, _, err = svc.GenerateClientConfig(ctx, userID)
	if errors.Is(err, ipam.ErrSubnetExhausted) {
		t.Fatal("the same valid user cannot be issued a profile after storage recovered: the final address is still leased to a discarded key")
	}
	if err != nil {
		t.Fatalf("expected issuance to succeed after the write recovered: %v", err)
	}
	if config == "" {
		t.Fatal("issuance succeeded without returning a configuration")
	}
	if n := svc.ipam.AllocatedCount(); n != 5 {
		t.Fatalf("a successful issuance must consume exactly the one remaining address: allocated=%d want=5", n)
	}
}
