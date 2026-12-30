package vpn

import (
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// FailoverOutcomeNotifier receives the authoritative result of one failover
// attempt. It is called from the failover path and must not perform blocking I/O
// on the caller's goroutine: the data-plane owner may hold Service.mu.
type FailoverOutcomeNotifier interface {
	NotifyFailoverOutcome(outcome models.FailoverOutcome)
}

// SetFailoverOutcomeNotifier registers the optional Phase 5 notification
// producer. It is safe to call while the service is running.
func (s *Service) SetFailoverOutcomeNotifier(notifier FailoverOutcomeNotifier) {
	if s == nil {
		return
	}
	s.notifyMu.Lock()
	s.failoverNotifier = notifier
	s.notifyMu.Unlock()
}

func (s *Service) notifyFailoverOutcome(outcome models.FailoverOutcome) {
	if s == nil {
		return
	}
	s.notifyMu.RLock()
	notifier := s.failoverNotifier
	s.notifyMu.RUnlock()
	if notifier != nil {
		notifier.NotifyFailoverOutcome(outcome)
	}
}

// failoverSourceSession identifies one connected live session that was placed
// on the source tunnel when an administrative failover started. Only its
// captured identity is used for outcome accounting; no captured telemetry is
// ever written.
type failoverSourceSession struct {
	ID            string
	PeerPublicKey string
}

// liveFailoverStateLocked reads the live session set once at the start of an
// administrative failover. It returns the peers holding any live session (so
// none of them can take the idle-hint arm) and the identities of the connected
// sessions still placed on sourceTunnelID. The caller holds Service.mu.
func (s *Service) liveFailoverStateLocked(sourceTunnelID int64) (map[string]bool, []failoverSourceSession) {
	if s.sessionMgr == nil {
		return nil, nil
	}
	live := s.sessionMgr.ListActiveSessionsSnapshot()
	if len(live) == 0 {
		return nil, nil
	}
	peers := make(map[string]bool, len(live))
	var cohort []failoverSourceSession
	for i := range live {
		sess := live[i]
		if sess.PeerPublicKey != "" {
			peers[sess.PeerPublicKey] = true
		}
		if sess.BackendTunnelID == sourceTunnelID && sess.Status == "connected" {
			cohort = append(cohort, failoverSourceSession{ID: sess.ID, PeerPublicKey: sess.PeerPublicKey})
		}
	}
	return peers, cohort
}

// strandedSourceSessionsLocked reports how many captured source sessions are
// still current, connected and placed on the source at the outcome point. It
// intersects by captured session identity with a terminal live snapshot under
// service ownership, so a retired or replaced session ID is never counted as
// stranded. The caller holds Service.mu.
func (s *Service) strandedSourceSessionsLocked(sourceTunnelID int64, cohort []failoverSourceSession) int {
	if s.sessionMgr == nil || len(cohort) == 0 {
		return 0
	}
	stranded := 0
	for _, captured := range cohort {
		live, ok := s.sessionMgr.GetSessionSnapshotByID(captured.ID)
		if !ok || live.PeerPublicKey != captured.PeerPublicKey || live.Status != "connected" || live.BackendTunnelID != sourceTunnelID {
			continue
		}
		stranded++
	}
	return stranded
}
