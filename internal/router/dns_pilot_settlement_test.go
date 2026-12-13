package router

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
)

func TestDNSPilotD3LostReadReplySettlesByID(t *testing.T) {
	reads := dnsReadCommandFixture()
	for i, name := range []string{"digest", "health", "A", "SOA"} {
		t.Run(name, func(t *testing.T) {
			f := newPilotFixture(t, false)
			intent := defaultPilotIntent()
			hook := func(command string) {
				if command == dnsRecreate {
					f.peer.configure(func(p *dnsDockerPeer) { p.loseRead = reads[i] })
				}
			}
			f.peer.replyHook.Store(&hook)
			checkPilotReply(t, f.submit(t, intent, '2'), 503, "dns_outcome_unknown", f.row.ID, intent, '2', "error")
			op := f.operation(t, intent.operation)
			if op.State != database.DNSStateUnknown || !op.ObservedAt.IsZero() {
				t.Fatalf("lost read stored %s at %v", op.State, op.ObservedAt)
			}
			next := intent
			next.operation = strings.Repeat("d", 32)
			checkPilotReply(t, f.submit(t, next, '3'), 409, "dns_busy", f.row.ID, next, '3', "refused")
			commands, _ := f.peer.observed()
			requirePilotCommands(t, commands, append(dnsApplyCommandFixture(), reads[:i+1]...))

			f.peer.configure(func(p *dnsDockerPeer) { p.loseRead = "" })
			f.peer.reset()
			if receipt := f.receiptState(t, intent, '4'); receipt["state"] != database.DNSStateVerified || receipt["observed_at"] == nil {
				t.Fatalf("matching read did not settle retained intent: %v", receipt)
			}
			commands, _ = f.peer.observed()
			requirePilotCommands(t, commands, reads)
		})
	}
}

func TestDNSPilotD3LostRenameLeavesMixedEvidence(t *testing.T) {
	f := newPilotFixture(t, false)
	intent := defaultPilotIntent()
	f.peer.configure(func(p *dnsDockerPeer) { p.dropped = 4 })
	checkPilotReply(t, f.submit(t, intent, '2'), 503, "dns_outcome_unknown", f.row.ID, intent, '2', "error")
	commands, published := f.peer.observed()
	requirePilotCommands(t, commands, dnsApplyCommandFixture()[:6])
	if !bytes.Equal(published, f.operation(t, intent.operation).Candidate) {
		t.Fatal("rename did not publish the candidate")
	}
	f.peer.reset()
	if receipt := f.receiptState(t, intent, '3'); receipt["state"] != database.DNSStateUnknown {
		t.Fatalf("mixed disk and serving evidence settled: %v", receipt)
	}
	commands, _ = f.peer.observed()
	requirePilotCommands(t, commands, dnsReadCommandFixture())
}

func TestDNSPilotD2AuthorityStopsApplyAfterPublish(t *testing.T) {
	f := newPilotFixture(t, false)
	intent := defaultPilotIntent()
	var opened atomic.Int32
	hook := func() {
		if opened.Add(1) == 7 {
			if _, err := f.db.DeleteKnownHost(context.Background(), f.row.ID); err != nil {
				t.Error(err)
			}
		}
	}
	f.peer.openHook.Store(&hook)
	checkPilotReply(t, f.submit(t, intent, '2'), 502, "dns_unresolved", f.row.ID, intent, '2', "refused")
	commands, published := f.peer.observed()
	requirePilotCommands(t, commands, dnsApplyCommandFixture()[:6])
	if op := f.operation(t, intent.operation); op.State != database.DNSStateUnresolved || !bytes.Equal(published, op.Candidate) {
		t.Fatalf("published change not retained as unresolved: %+v", op)
	}
}

func TestDNSPilotD3CanceledSubmitSavesUnknown(t *testing.T) {
	f := newPilotFixture(t, false)
	intent := defaultPilotIntent()
	f.peer.configure(func(p *dnsDockerPeer) { p.dropped = 2 })
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		hook := func(command string) {
			if command == dnsCheckCandidate {
				cancel()
			}
		}
		f.peer.replyHook.Store(&hook)
		f.r.ServeHTTP(w, r.WithContext(ctx))
	})
	w := pilotCall(t, wrapped, f.row.ID, pilotSave, intent.body(t, "submit", '2'), "admin", true)
	checkPilotReply(t, w, 503, "dns_outcome_unknown", f.row.ID, intent, '2', "error")
	commands, _ := f.peer.observed()
	requirePilotCommands(t, commands, dnsApplyCommandFixture()[:3])
	if op := f.operation(t, intent.operation); op.State != database.DNSStateUnknown {
		t.Fatalf("canceled submit stored %s; want unknown", op.State)
	}
}

func TestDNSPilotD3FailedSettlementCannotReportAdmission(t *testing.T) {
	f := newPilotFixture(t, false)
	intent := defaultPilotIntent()
	if _, err := f.db.ExecContext(t.Context(), `CREATE TRIGGER reject_dns_settle BEFORE UPDATE ON dns_operations
		BEGIN SELECT RAISE(ABORT, 'fixture settlement failure'); END`); err != nil {
		t.Fatal(err)
	}
	checkPilotReply(t, f.submit(t, intent, '2'), 503, "dns_outcome_unknown", f.row.ID, intent, '2', "error")
	commands, _ := f.peer.observed()
	requirePilotCommands(t, commands, append(dnsApplyCommandFixture(), dnsReadCommandFixture()...))
	if op := f.operation(t, intent.operation); op.State != database.DNSStatePending {
		t.Fatalf("failed update changed state to %s", op.State)
	}
	if _, err := f.db.ExecContext(t.Context(), `DROP TRIGGER reject_dns_settle`); err != nil {
		t.Fatal(err)
	}
	f.peer.reset()
	if receipt := f.receiptState(t, intent, '3'); receipt["state"] != database.DNSStateVerified {
		t.Fatalf("successful observation after store recovery did not settle: %v", receipt)
	}
	commands, _ = f.peer.observed()
	requirePilotCommands(t, commands, dnsReadCommandFixture())
}

func TestDNSPilotD3ReplayIsLocalWithPoolClosed(t *testing.T) {
	f := newPilotFixture(t, false)
	intent := defaultPilotIntent()
	checkPilotReply(t, f.submit(t, intent, '2'), 202, "", f.row.ID, intent, '2', "accepted")
	f.peer.reset()
	if err := f.pool.Close(); err != nil {
		t.Fatal(err)
	}
	if receipt := f.receiptState(t, intent, '3'); receipt["state"] != database.DNSStateVerified {
		t.Fatalf("retained receipt missing during outage: %v", receipt)
	}
	replay := checkPilotReply(t, f.submit(t, intent, '4'), 202, "", f.row.ID, intent, '4', "accepted")
	if replay["admission"] != "replay" {
		t.Fatalf("retained admission: %v", replay)
	}
	changed := intent
	changed.ipv4 = "198.51.100.7"
	checkPilotReply(t, f.submit(t, changed, '5'), 409, "dns_id_conflict", f.row.ID, changed, '5', "refused")
	commands, _ := f.peer.observed()
	requirePilotCommands(t, commands, nil)
}
