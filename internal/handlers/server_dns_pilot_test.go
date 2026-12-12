package handlers

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

type dnsBudgetPool struct {
	SSHPoolProvider // Generic checkout must not be used by this test.
	deadline        time.Time
	rowID           int64
}

func (p *dnsBudgetPool) GetDNSPilot(ctx context.Context, row *models.Server, _ ssh.DNSPilotBinding) (*ssh.Client, error) {
	p.deadline, _ = ctx.Deadline()
	if row != nil {
		p.rowID = row.ID
	}
	return nil, errors.New("fixture refuses before dispatch")
}

func TestDNSPilotCheckoutSharesExchangeBudget(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	rowID, err := db.CreateServer(t.Context(), &models.Server{Name: "DNS budget fixture", Host: "192.0.2.9"})
	if err != nil {
		t.Fatal(err)
	}
	// A receipt only reaches the transport for an operation the panel retained;
	// its identity is the one dnsTestRequest carries.
	if _, err := db.ReserveDNSOperation(t.Context(), &database.DNSOperation{
		OperationID: strings.Repeat("3", 32), ServerID: rowID, BaseToken: strings.Repeat("4", 32),
		Incarnation: strings.Repeat("2", 32), ExpectedIPv4: "192.0.2.6", Commands: []string{"fixture step"},
	}, func(int64) ([]byte, string, error) {
		return []byte("fixture zone"), strings.Repeat("a", 64), nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		kind string
		want time.Duration
	}{
		{"submit", dnsSubmitBudget},
		{"receipt", dnsReadBudget},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			pool := &dnsBudgetPool{}
			h.sshPool = pool
			before := time.Now()
			request := dnsTestRequest(tc.kind)
			_, code := h.exchangeDNSPilot(t.Context(), rowID, request)
			after := time.Now()
			wantCode := ""
			if tc.kind == "submit" {
				wantCode = dnsUnavailable(tc.kind)
			}
			if code != wantCode || pool.rowID != rowID || pool.deadline.Before(before.Add(tc.want)) || pool.deadline.After(after.Add(tc.want)) {
				t.Fatalf("checkout did not inherit the %s exchange budget: %v, row %d, code %s", tc.kind, pool.deadline, pool.rowID, code)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			parentDeadline, _ := ctx.Deadline()
			h.exchangeDNSPilot(ctx, rowID, request)
			if !pool.deadline.Equal(parentDeadline) {
				t.Fatal("checkout extended the caller's earlier deadline")
			}
		})
	}
}

// The submit budget is the sum of the contract's per-call bounds, not one
// call's timeout: four bounded commands, the bounded apply and four reads.
func TestDNSPilotBudgetsFollowTheContract(t *testing.T) {
	if dnsFileBudget != 10*time.Second || dnsApplyBudget != 60*time.Second {
		t.Fatalf("step budgets = %s / %s, want 10s / 60s", dnsFileBudget, dnsApplyBudget)
	}
	if dnsSubmitBudget != 140*time.Second || dnsReadBudget != 40*time.Second {
		t.Fatalf("exchange budgets = %s / %s, want 140s / 40s", dnsSubmitBudget, dnsReadBudget)
	}
}
