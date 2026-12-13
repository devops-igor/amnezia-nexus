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
	for _, tc := range []struct {
		kind string
		want time.Duration
	}{
		{"submit", DNSPilotSubmitTimeout},
		{"receipt", dnsReadBudget},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			h, db, _ := setupTestHandlers(t)
			rowID, err := db.CreateServer(t.Context(), &models.Server{Name: "DNS budget fixture", Host: "192.0.2.9"})
			if err != nil {
				t.Fatal(err)
			}
			request := dnsBudgetRequest(tc.kind)
			if tc.kind == "receipt" {
				// Only a retained, unsettled receipt reaches SSH.
				op := request.operation(rowID)
				op.State, op.Serial = database.DNSStatePending, 2
				op.Candidate, op.CandidateSHA256 = []byte("fixture zone"), strings.Repeat("a", 64)
				if replay, err := db.ReserveDNSOperation(t.Context(), op, 0); err != nil || replay {
					t.Fatalf("reserve receipt fixture: replay=%v err=%v", replay, err)
				}
			}
			pool := &dnsBudgetPool{}
			h.sshPool = pool
			before := time.Now()
			wantCode := ""
			if tc.kind == "submit" {
				request.OperationID = strings.Repeat("5", 32) // New intent reaches SSH, a replay does not.
				wantCode = dnsUnavailable(tc.kind)
			}
			_, code := h.exchangeDNSPilot(t.Context(), rowID, request)
			after := time.Now()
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

func dnsBudgetRequest(kind string) dnsRequest {
	r := dnsTestRequest(kind)
	r.BaseToken = "00000000000000000000000000000001"
	return r
}

// Two prepublication reads, four file steps, the apply, and four read-back
// calls, plus checkout and bookkeeping. Receipt uses only read-back calls.
func TestDNSPilotBudgetsFollowTheContract(t *testing.T) {
	if dnsFileBudget != 10*time.Second || dnsApplyBudget != 60*time.Second {
		t.Fatalf("step budgets = %s / %s, want 10s / 60s", dnsFileBudget, dnsApplyBudget)
	}
	if DNSPilotSubmitTimeout != 180*time.Second || dnsReadBudget != 40*time.Second {
		t.Fatalf("exchange budgets = %s / %s, want 180s / 40s", DNSPilotSubmitTimeout, dnsReadBudget)
	}
}
