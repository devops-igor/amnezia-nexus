package vpn

import (
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
)

// A8: the stale-ownership loss is folded by BOTH lifetime helpers, so an
// engine retirement or a retained-plus-live merge cannot silently drop it. A
// field that only one helper knows about reads as zero in the other, which is
// the exact silent-loss shape this counter must not have.
func TestIngressLossTotalsFoldStaleOwnership(t *testing.T) {
	before := ingressLossTotals{router: ingress.Stats{StaleOwnershipDrops: 2}}
	after := ingressLossTotals{router: ingress.Stats{StaleOwnershipDrops: 5}}

	if got := ingressLossDelta(after, before).router.StaleOwnershipDrops; got != 3 {
		t.Fatalf("retirement delta = %d, want 3", got)
	}
	if got := addIngressLosses(after, before).router.StaleOwnershipDrops; got != 7 {
		t.Fatalf("retained + live = %d, want 7", got)
	}
}
