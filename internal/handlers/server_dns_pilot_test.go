package handlers

import (
	"context"
	"errors"
	"testing"
	"time"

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
	for _, tc := range []struct {
		kind string
		want time.Duration
	}{{"submit", 20 * time.Second}, {"receipt", 8 * time.Second}} {
		t.Run(tc.kind, func(t *testing.T) {
			pool := &dnsBudgetPool{}
			h.sshPool = pool
			before := time.Now()
			request := dnsRequest{dnsExchangeID: dnsTestIdentity(tc.kind), Candidate: "fixture"}
			_, code := h.exchangeDNSPilot(t.Context(), rowID, request)
			after := time.Now()
			if code != dnsUnavailable(tc.kind) || pool.rowID != rowID || pool.deadline.Before(before.Add(tc.want)) || pool.deadline.After(after.Add(tc.want)) {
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
