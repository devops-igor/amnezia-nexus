package database

import (
	"context"
	"database/sql"
	"net/netip"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// EligiblePeer is the shared pure portal-access eligibility expression. Device,
// credential-principal, duplicate and subnet validation remain runtime duties.
func EligiblePeer(u models.User, c models.UserConnection, now time.Time) bool {
	return u.Enabled &&
		(u.ExpiresAt == nil || u.ExpiresAt.IsZero() || !now.After(*u.ExpiresAt)) &&
		(u.ExpirationDate == nil || u.ExpirationDate.IsZero() || !now.After(*u.ExpirationDate)) &&
		(u.TrafficLimit <= 0 || u.TrafficUsed < u.TrafficLimit) &&
		c.ClientParams["disabled"] != true && c.ClientParams["config_regeneration_required"] != true &&
		c.ClientParams["quarantined_ip_collision"] == nil
}

// quarantineRetainedAddress returns the conflicting address the recovery
// quarantine recorded for this row. A quarantine keeps the losing claimant's
// client key while clearing assigned_ip, so the durable collision evidence is
// the only address its retired identity ever had. Only that exact recovery
// shape (retained key, regeneration required, valid IPv4 collision text)
// qualifies; every other partial row remains an addressless invalid target.
func quarantineRetainedAddress(c models.UserConnection) (string, bool) {
	if c.ClientID == "" || c.ClientParams["config_regeneration_required"] != true {
		return "", false
	}
	text, ok := c.ClientParams["quarantined_ip_collision"].(string)
	if !ok {
		return "", false
	}
	ip, err := netip.ParseAddr(text)
	if err != nil || !ip.Is4() {
		return "", false
	}
	return ip.String(), true
}

// connectionTargetIdentity freezes the connection's portal identity fields.
// A fully blank placeholder has no portal identity; a supported quarantine
// keeps its retained collision address on the identity so a retirement can
// prove it. The row stays Invalid (never grantable) until regenerated.
func connectionTargetIdentity(c models.UserConnection) (PeerSyncTarget, bool, bool) {
	ipValue, ipPresent := c.ClientParams["assigned_ip"]
	ipText, ipIsText := ipValue.(string)
	if c.ClientID == "" && ipText == "" && (!ipPresent || ipIsText) {
		return PeerSyncTarget{}, false, false
	}
	target := PeerSyncTarget{UserID: c.UserID, ConnectionID: c.ID, PeerPublicKey: c.ClientID}
	ip, err := netip.ParseAddr(ipText)
	if err == nil && ip.Is4() {
		target.AssignedIP = ip.String()
	}
	if addr, ok := quarantineRetainedAddress(c); ok && target.AssignedIP == "" {
		target.AssignedIP = addr
		return target, true, true
	}
	return target, true, false
}

// PeerSyncConnectionTarget freezes only matching inputs, never a user/config
// object. Present is a requested effect, NOT a declaration of device validity.
// A fully blank placeholder has no effect; a partial identity is invalid.
func PeerSyncConnectionTarget(u models.User, c models.UserConnection, now time.Time) (PeerSyncTarget, bool) {
	if !portalScopedConnection(&c) {
		return PeerSyncTarget{}, false
	}
	target, present, quarantined := connectionTargetIdentity(c)
	if !present {
		return PeerSyncTarget{}, false
	}
	switch {
	case c.ClientID == "" || target.AssignedIP == "" || quarantined:
		target.Kind = PeerSyncEffectInvalid
	case !EligiblePeer(u, c, now):
		target.Kind = PeerSyncEffectAbsent
	default:
		target.Kind = PeerSyncEffectPresent
	}
	return target, true
}

// peerSyncProjection is the secret-free semantic access projection. Quota is
// represented by its eligibility side, not raw counter magnitudes.
type peerSyncProjection struct {
	target                                                   PeerSyncTarget
	enabled, quotaAllowed, disabled, regeneration, collision bool
	expiresAt, expirationDate                                time.Time
}

type peerSyncWrite struct {
	before, after  []peerSyncProjection
	keys           []PeerAuthorityKey
	global, notify bool
	noTargets      bool
	revokes        []PeerRevokeEvent
	unknown        []PeerSyncTarget
}

// peerSyncPublication owns finite post-commit duties independently of receipt
// interest. Dispatch completion and readiness never depend on caller cancellation.
type peerSyncPublication struct {
	once       sync.Once
	db         *DB
	ids        []PeerSyncObligationID
	dispatches []uint64
}

func (p *peerSyncPublication) Publish() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		for _, id := range p.dispatches {
			p.db.finishPeerSyncDispatch(id)
		}
		p.db.publishPeerSyncTargets(p.ids)
	})
}

// commitPeerRuntimeChange admits even no-effect calls before relevance or SQL.
// It binds exact effects and supersedes incompatible unresolved intent under the
// existing authority fence, with no runtime callbacks under that fence.
func (d *DB) commitPeerRuntimeChange(ctx context.Context, write func() (peerSyncWrite, error)) (*peerSyncPublication, error) {
	d.authority.mu.Lock()
	defer d.authority.mu.Unlock()
	r, err := d.admitPeerSyncWrite(ctx)
	if err != nil {
		return nil, err
	}
	defer d.finishPeerSyncWrite(r)
	change, err := write()
	if err != nil {
		return nil, err
	}
	p := &peerSyncPublication{db: d}
	if len(change.keys) != 0 || change.global {
		d.authority.recordLocked(change.keys, change.global)
		d.failUnknownPeerSyncTargets(change)
		d.supersedePeerSyncTargets(change.incompatible)
		p.ids = d.bindPeerSyncTargets(r, d.authority.rev, change.targets())
	}
	for _, event := range change.revokes {
		p.dispatches = append(p.dispatches, d.beginPeerSyncDispatch(event))
	}
	return p, nil
}

func (w peerSyncWrite) targets() []PeerSyncTarget {
	if w.noTargets {
		return nil
	}
	targets := append([]PeerSyncTarget(nil), w.unknown...)
	for _, old := range w.before {
		retired := true
		for _, next := range w.after {
			if samePeerSyncIdentity(old.target, next.target) {
				retired = false
				break
			}
		}
		if retired {
			target := old.target
			target.Kind = PeerSyncEffectAbsent
			targets = append(targets, target)
		}
	}
	for _, next := range w.after {
		targets = append(targets, next.target)
	}
	return targets
}

func samePeerSyncIdentity(a, b PeerSyncTarget) bool {
	a.Kind, b.Kind = PeerSyncEffectUnknown, PeerSyncEffectUnknown
	return a == b
}

// Absent refers to the retired identity, not to whichever sibling/successor
// later shares its address. Only restoration of that identity contradicts it.
func (w peerSyncWrite) incompatible(target PeerSyncTarget) bool {
	if len(w.unknown) != 0 {
		// A failed post-read is not evidence of a conflicting identity. The
		// final worker read must fail/prove the old intent, not guess here.
		return false
	}
	for _, next := range w.after {
		if newPeerSyncConflict(target, next, w.before) {
			return true
		}
	}
	for _, old := range w.before {
		if !samePeerSyncIdentity(old.target, target) {
			continue
		}
		for _, next := range w.after {
			if samePeerSyncIdentity(next.target, target) {
				if target.Kind == PeerSyncEffectAbsent {
					return next.target.Kind != PeerSyncEffectAbsent
				}
				return next != old || next.target.Kind != target.Kind
			}
		}
		return target.Kind != PeerSyncEffectAbsent
	}
	// A deleted identity may be restored by a create, without a before row.
	for _, next := range w.after {
		if samePeerSyncIdentity(next.target, target) && target.Kind == PeerSyncEffectAbsent {
			return next.target.Kind != PeerSyncEffectAbsent
		}
	}
	return false
}

// A competing eligible identity can invalidate a frozen grant without changing
// its own row. Detect only new collisions, not an unrelated sibling restatement.
func newPeerSyncConflict(target PeerSyncTarget, next peerSyncProjection, before []peerSyncProjection) bool {
	if target.Kind != PeerSyncEffectPresent || next.target.Kind != PeerSyncEffectPresent || samePeerSyncIdentity(target, next.target) {
		return false
	}
	keyConflict := target.PeerPublicKey != "" && target.PeerPublicKey == next.target.PeerPublicKey
	ipConflict := target.AssignedIP != "" && target.AssignedIP == next.target.AssignedIP
	if !keyConflict && !ipConflict {
		return false
	}
	for _, old := range before {
		if old == next {
			return false
		}
	}
	return true
}

// A committed write whose post-read failed cannot preserve an unresolved
// intent for later ABA adoption. This is a read failure, not evidence for broad
// user-key supersession. Only identities in its exact before projection fail.
func (d *DB) failUnknownPeerSyncTargets(change peerSyncWrite) {
	if len(change.unknown) == 0 {
		return
	}
	c := &d.peerSync
	c.mu.Lock()
	defer c.unlock()
	for _, member := range c.pending {
		for _, old := range change.before {
			if samePeerSyncIdentity(member.obligation.Target, old.target) {
				c.settle(member, peerSyncResult(PeerSyncResultFailed, nil))
				break
			}
		}
	}
}

// quarantineCollisionValue preserves the recorded collision address as a
// canonical IPv4 string and falls back to the presence-only marker for any
// other shape.
func quarantineCollisionValue(text string) any {
	if ip, err := netip.ParseAddr(text); err == nil && ip.Is4() {
		return ip.String()
	}
	return true
}

// readPeerSyncProjections selects only access inputs. JSON credential/config
// blobs and password hashes are never retained in write or observer state.
// Caller holds the authority write fence; the query has a finite bound.
func (d *DB) readPeerSyncProjections(ctx context.Context, where string, args ...any) ([]peerSyncProjection, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// #nosec G202 -- where is a fixed internal predicate; values use placeholders.
	query := `WITH projected_connections AS (
		SELECT id, user_id, client_id, server_id, protocol,
		CASE WHEN json_valid(client_params) THEN client_params ELSE '{}' END AS params
		FROM user_connections)
		SELECT c.id, c.user_id, COALESCE(c.client_id, ''),
		CASE WHEN json_type(c.params, '$.assigned_ip') = 'text' THEN json_extract(c.params, '$.assigned_ip') ELSE '' END,
		COALESCE(json_type(c.params, '$.assigned_ip') != 'text', 0),
		COALESCE(json_type(c.params, '$.disabled') = 'true', 0),
		COALESCE(json_type(c.params, '$.config_regeneration_required') = 'true', 0),
		COALESCE(json_type(c.params, '$.quarantined_ip_collision') NOT IN ('null'), 0),
		COALESCE(CASE WHEN json_type(c.params, '$.quarantined_ip_collision') = 'text' THEN json_extract(c.params, '$.quarantined_ip_collision') ELSE '' END, ''),
		COALESCE(u.enabled, 0), COALESCE(u.traffic_limit <= 0 OR u.traffic_used < u.traffic_limit, 0),
		u.expires_at, u.expiration_date
		FROM projected_connections c LEFT JOIN users u ON u.id = c.user_id
		WHERE c.server_id = 0 AND c.protocol IN ('awg', 'awg2', 'awg_legacy') AND (` + where + `) ORDER BY c.id`
	rows, err := d.sqlDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var projections []peerSyncProjection
	now := time.Now()
	for rows.Next() {
		var p peerSyncProjection
		var ip string
		var ipNonText bool
		var collisionIP string
		var expires, expiration sql.NullString
		if err := rows.Scan(&p.target.ConnectionID, &p.target.UserID, &p.target.PeerPublicKey, &ip, &ipNonText,
			&p.disabled, &p.regeneration, &p.collision, &collisionIP, &p.enabled, &p.quotaAllowed, &expires, &expiration); err != nil {
			return nil, err
		}
		p.expiresAt, p.expirationDate = parseTime(expires.String), parseTime(expiration.String)
		u := models.User{Enabled: p.enabled, ExpiresAt: &p.expiresAt, ExpirationDate: &p.expirationDate}
		if !p.quotaAllowed {
			u.TrafficLimit, u.TrafficUsed = 1, 1
		}
		c := models.UserConnection{ID: p.target.ConnectionID, UserID: p.target.UserID,
			Protocol: "awg", ClientID: p.target.PeerPublicKey, ClientParams: map[string]any{
				"assigned_ip": ip, "disabled": p.disabled, "config_regeneration_required": p.regeneration,
			}}
		// Preserve only the invalid type fact, never an arbitrary JSON value.
		// nil is a present non-text value to the shared pure classifier.
		if ipNonText {
			c.ClientParams["assigned_ip"] = nil
		}
		if p.collision {
			c.ClientParams["quarantined_ip_collision"] = quarantineCollisionValue(collisionIP)
		}
		if target, present := PeerSyncConnectionTarget(u, c, now); present {
			p.target = target
			projections = append(projections, p)
		}
	}
	return projections, rows.Err()
}

// capturePeerSyncWrite preserves the statement's existing atomicity. A failed
// pre-read prevents SQL; a failed post-read never replays an already committed
// statement and creates explicit unknown evidence instead of no-effect success.
func (d *DB) capturePeerSyncWrite(ctx context.Context, where string, args []any, write func() (peerSyncWrite, error)) (peerSyncWrite, error) {
	before, err := d.readPeerSyncProjections(ctx, where, args...)
	if err != nil {
		return peerSyncWrite{}, err
	}
	change, err := write()
	if err != nil {
		return peerSyncWrite{}, err
	}
	change.before = before
	if len(change.keys) == 0 && !change.global {
		return change, nil
	}
	change.after, err = d.readPeerSyncProjections(context.WithoutCancel(ctx), where, args...)
	if err != nil {
		for _, key := range change.keys {
			change.unknown = append(change.unknown, PeerSyncTarget{UserID: key.UserID, ConnectionID: key.ConnectionID})
		}
		if len(change.unknown) == 0 {
			change.unknown = append(change.unknown, PeerSyncTarget{})
		}
	}
	return change, nil
}

func (d *DB) dispatchPeerSyncWrite(ctx context.Context, p *peerSyncPublication, change peerSyncWrite) error {
	defer p.Publish()
	for _, event := range change.revokes {
		d.recordPeerRevoke(ctx, event)
	}
	if change.notify {
		return d.notifyPeerChange(ctx)
	}
	return nil
}
