package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/cps"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/policy"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ipam"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

var (
	mimicryPacketsMu       sync.RWMutex
	generateMimicryPackets = cps.GenerateMimicryPackets

	preAssignmentHookMu          sync.RWMutex
	preAssignmentLockHookForTest func()
)

func setGenerateMimicryPacketsForTest(fn func(ctx context.Context, mimicry string, domain string, sshClient ssh.SSHClient) (map[string]string, error)) func() {
	mimicryPacketsMu.Lock()
	orig := generateMimicryPackets
	generateMimicryPackets = fn
	mimicryPacketsMu.Unlock()
	return func() {
		mimicryPacketsMu.Lock()
		generateMimicryPackets = orig
		mimicryPacketsMu.Unlock()
	}
}

// SetPreAssignmentLockHookForTest installs a test hook called after client keypair
// generation and immediately before acquiring assignmentMu in renderClientConfigForConnection.
func SetPreAssignmentLockHookForTest(fn func()) func() {
	preAssignmentHookMu.Lock()
	orig := preAssignmentLockHookForTest
	preAssignmentLockHookForTest = fn
	preAssignmentHookMu.Unlock()
	return func() {
		preAssignmentHookMu.Lock()
		preAssignmentLockHookForTest = orig
		preAssignmentHookMu.Unlock()
	}
}

// SetPreAssignmentLockHookForTest installs a test hook on Service.
func (s *Service) SetPreAssignmentLockHookForTest(fn func()) func() {
	return SetPreAssignmentLockHookForTest(fn)
}

var (
	// ErrConnectionCreatedConcurrently is returned when client config generation raced
	// with a concurrent creation of the user's connection while awgConn was nil.
	ErrConnectionCreatedConcurrently = errors.New("connection was created concurrently; retry")

	// ErrUserNotFound is returned when the target user does not exist in the database.
	ErrUserNotFound = errors.New("user not found")

	// ErrBadRequest indicates an invalid or unsupported client configuration request.
	ErrBadRequest = errors.New("invalid client configuration request")

	// ErrInvalidParameter indicates an invalid client configuration parameter.
	ErrInvalidParameter = errors.New("invalid client configuration parameter")

	// ErrAccessDenied indicates forbidden access to the client configuration.
	ErrAccessDenied = errors.New("access denied")
)

// GenerateUserClientConfig is an alias for GenerateClientConfig for API clarity.
func (s *Service) GenerateUserClientConfig(ctx context.Context, userID string) (string, string, error) {
	return s.GenerateClientConfig(ctx, userID)
}

func resolveHeaderProtectionKey(ctx context.Context, db *database.DB, cfg *models.VPNConfig, awgParams *awg.AWGParams) {
	if awgParams.HeaderProtectionKey == "" {
		if cfg != nil && cfg.HeaderProtectionKey != "" {
			awgParams.HeaderProtectionKey = cfg.HeaderProtectionKey
		} else if db != nil {
			if vpnCfg, err := db.GetVPNConfig(ctx); err == nil && vpnCfg != nil && vpnCfg.HeaderProtectionKey != "" {
				awgParams.HeaderProtectionKey = vpnCfg.HeaderProtectionKey
			}
		}
	}
	if awgParams.HeaderProtectionKey != "" {
		ensureMinJunk := func(valStr *string, minVal int) {
			num, err := strconv.Atoi(*valStr)
			if err != nil || num < minVal {
				*valStr = strconv.Itoa(minVal)
			}
		}
		ensureMinJunk(&awgParams.InitPacketJunkSize, 12)
		ensureMinJunk(&awgParams.ResponsePacketJunkSize, 12)
		ensureMinJunk(&awgParams.CookieReplyPacketJunkSize, 12)
		ensureMinJunk(&awgParams.TransportPacketJunkSize, 12)
	}
}

func resolveContentPadding(ctx context.Context, db *database.DB, cfg *models.VPNConfig) (bool, string) {
	if cfg != nil && cfg.ContentPaddingAddition != "" && cfg.ContentPaddingAddition != "false" && cfg.ContentPaddingAddition != "0" {
		val := cfg.ContentPaddingAddition
		if val == "true" || val == "yes" || val == "1" {
			val = "16-64"
		}
		return true, val
	}
	if db == nil {
		return false, ""
	}
	srvs, err := db.GetAllServers(ctx)
	if err != nil {
		return false, ""
	}
	for _, srv := range srvs {
		if srv.Protocols == nil {
			continue
		}
		awgInfo, ok := srv.Protocols["awg"].(map[string]any)
		if !ok {
			continue
		}
		params, ok := awgInfo["awg_params"].(map[string]any)
		if !ok {
			continue
		}
		if cp, ok := params["awg_content_padding"]; ok {
			if b, _ := strconv.ParseBool(fmt.Sprint(cp)); b {
				return true, "16-64"
			}
		}
		if cp, ok := params["content_padding_addition"].(string); ok && cp != "" && cp != "false" {
			return true, cp
		}
	}
	return false, ""
}

type clientConfigParameters struct {
	clientPub  string
	clientPriv string
	rat        *awg.TimingRange
	rt         *awg.TimingRange
	rej        *awg.TimingRange
	kt         *awg.TimingRange
	mha        *awg.TimingRange
	pk         *awg.TimingRange
	cpAdd      *string
	// freshKey reports that resolveClientConfigParameters MINTED this keypair
	// rather than adopting one the connection row already stored. Only a
	// freshly minted credential may be recorded to the requesting principal at
	// issuance; an adopted key's principal was decided when it was minted
	// (issue #408).
	freshKey bool
}

func resolveClientConfigParameters(awgConn *models.UserConnection, cpEnabled bool, cpVal string) (*clientConfigParameters, error) {
	res := &clientConfigParameters{}
	if awgConn != nil && len(awgConn.ClientParams) > 0 {
		res.rat = getTimingParam(awgConn.ClientParams, "rekey_after_time")
		res.rt = getTimingParam(awgConn.ClientParams, "rekey_timeout")
		res.rej = getTimingParam(awgConn.ClientParams, "reject_after_time")
		res.kt = getTimingParam(awgConn.ClientParams, "keepalive_timeout")
		res.mha = getTimingParam(awgConn.ClientParams, "max_handshake_attempts")
		res.pk = getTimingParam(awgConn.ClientParams, "persistent_keepalive")
		res.clientPriv = getStringParam(awgConn.ClientParams, "client_private_key")
		if res.clientPriv != "" && awgConn.ClientID != "" {
			res.clientPub = awgConn.ClientID
		}
		if s := getStringParam(awgConn.ClientParams, "content_padding_addition"); s != "" {
			res.cpAdd = &s
		}
	}

	rtBackfilled := (res.rt == nil)
	ratBackfilled := (res.rat == nil)

	if res.rat == nil {
		res.rat = awg.GenerateRekeyAfterTime()
	}
	if res.rt == nil {
		res.rt = awg.GenerateRekeyTimeout()
	}
	if res.rej == nil {
		res.rej = awg.GenerateRejectAfterTime()
	}
	if res.kt == nil {
		res.kt = awg.GenerateKeepaliveTimeout()
	}
	if res.mha == nil {
		res.mha = awg.GenerateMaxHandshakeAttempts()
	}
	if res.pk == nil {
		res.pk = awg.GeneratePersistentKeepalive()
	}

	if rtBackfilled && !ratBackfilled {
		if res.rt.Hi >= res.rat.Lo {
			res.rt.Hi = max(1, res.rat.Lo-1)
			if res.rt.Lo > res.rt.Hi {
				res.rt.Lo = res.rt.Hi
			}
		}
		// Clamp below any stored reject_after_time too: the regenerated rat may
		// extend past a stored rej (e.g. stored rt=110, rej=125, generated
		// rat=111-128). EnforceTimingOrdering is not called here because stored
		// values must not be mutated, so clamp the regenerated ranges instead.
		awg.EnforceTimingOrdering(nil, res.rat, res.rej)
	} else if ratBackfilled && !rtBackfilled {
		if res.rat.Lo <= res.rt.Hi {
			res.rat.Lo = res.rt.Hi + 1
			if res.rat.Hi < res.rat.Lo {
				res.rat.Hi = res.rat.Lo
			}
		}
		// Same: regenerated rat raised above stored rt.Hi may now collide with
		// a stored rej; re-check invariant 2 without touching stored values.
		awg.EnforceTimingOrdering(nil, res.rat, res.rej)
	} else {
		awg.EnforceTimingOrdering(res.rt, res.rat, res.rej)
	}

	if res.cpAdd == nil && cpEnabled {
		res.cpAdd = &cpVal
	}

	if res.clientPub == "" || res.clientPriv == "" {
		pub, priv, err := tunnel.GenerateCurve25519KeyPair()
		if err != nil {
			return nil, err
		}
		res.clientPub = pub
		res.clientPriv = priv
		res.freshKey = true
	}

	return res, nil
}

// refuseForeignCredential fails closed when the credential about to be rendered
// is durably bound to a principal other than the requesting user (issue #408).
//
// The check is a POSITIVE durable fact: a recorded principal that disagrees.
// An absent record is not a refusal — credentials issued before the record
// existed cannot be reconstructed, and refusing every unknown key would deny
// configuration to every legacy user. Every config consumer reaches this
// renderer, so the secret-release boundary and the reconciler's admission
// boundary decide from the same recorded principal.
func refuseForeignCredential(ctx context.Context, db *database.DB, clientPub, userID string) error {
	if db == nil || clientPub == "" {
		return nil
	}
	recorded, known, err := db.GetPeerCredentialPrincipal(ctx, clientPub)
	if err != nil {
		return fmt.Errorf("read credential principal: %w", err)
	}
	if !principalConflicts(recorded, known, userID) {
		return nil
	}
	return fmt.Errorf("%w: this client credential is bound to a different account; issue a new client credential", ErrAccessDenied)
}

// GenerateClientConfigForConnection generates or retrieves client configuration for a specific connection ID.
func (s *Service) GenerateClientConfigForConnection(ctx context.Context, userID string, connectionID string) (string, string, error) {
	s.mu.RLock()
	db := s.db
	cfg := s.cfg
	portalPub := s.portalPubKey
	s.mu.RUnlock()

	if db == nil {
		return "", "", errors.New("database not available")
	}

	user, err := db.GetUser(ctx, userID)
	if err != nil {
		return "", "", fmt.Errorf("failed to get user: %w", err)
	}
	if user == nil {
		return "", "", ErrUserNotFound
	}

	conn, err := db.GetConnection(ctx, connectionID)
	if err != nil {
		return "", "", fmt.Errorf("failed to get connection: %w", err)
	}
	if conn == nil {
		return "", "", errors.New("connection not found")
	}
	if conn.UserID != userID {
		return "", "", errors.New("unauthorized: connection does not belong to user")
	}
	if conn.ServerID != 0 {
		return "", "", fmt.Errorf("connection %s is not a load balancer connection (server_id=%d)", connectionID, conn.ServerID)
	}
	if conn.Protocol != "" && models.NormalizeProtocol(conn.Protocol) != "awg" {
		return "", "", fmt.Errorf("unsupported protocol %q for load balancer connection", conn.Protocol)
	}

	return s.renderClientConfigForConnection(ctx, db, cfg, portalPub, user, conn, true)
}

// GenerateClientConfig builds an AWG client configuration for connecting to this portal VPN endpoint.
func (s *Service) GenerateClientConfig(ctx context.Context, userID string) (string, string, error) {
	s.mu.RLock()
	db := s.db
	cfg := s.cfg
	portalPub := s.portalPubKey
	s.mu.RUnlock()

	if db == nil {
		return "", "", errors.New("database not available")
	}

	user, err := db.GetUser(ctx, userID)
	if err != nil {
		return "", "", fmt.Errorf("failed to get user: %w", err)
	}
	if user == nil {
		return "", "", ErrUserNotFound
	}

	awgConn := findAWGConnection(ctx, db, user)
	return s.renderClientConfigForConnection(ctx, db, cfg, portalPub, user, awgConn, false)
}

// defaultClientDNSServers renders the external resolver pair every generated
// client configuration pushes.
//
// It derives from policy.DefaultUpstreams(), the same definition the policy
// resolver falls back to, so the rendered pair and the resolver cannot drift
// apart. Only plain-transport entries are rendered: a future DoT or DoH default
// must never appear as a plain DNS directive, which would be a silent
// downgrade for the client.
//
// The panel's own gateway address is never rendered. A profile that named it
// would depend on a resolver the panel no longer runs: policy routing no longer
// steers clients, so a profile carrying its gateway would lose DNS.
func defaultClientDNSServers() (string, string) {
	first, second := "", ""
	for _, upstream := range policy.DefaultUpstreams() {
		if upstream.EffectiveTransport() != policy.TransportPlain {
			continue
		}
		switch {
		case first == "":
			first = upstream.Address
		case second == "":
			second = upstream.Address
		}
	}
	if second == "" {
		second = first
	}
	return first, second
}

func (s *Service) renderClientConfigForConnection(
	ctx context.Context,
	db *database.DB,
	cfg *models.VPNConfig,
	portalPub string,
	user *models.User,
	awgConn *models.UserConnection,
	isExplicit bool,
) (string, string, error) {
	listenPort := 51820
	if cfg != nil && cfg.ListenPort > 0 {
		listenPort = cfg.ListenPort
	}

	endpointStr, err := s.resolveClientConfigEndpoint(ctx, cfg, listenPort)
	if err != nil {
		return "", "", err
	}
	awgParams := awg.AWGParamsFromVPNConfig(cfg)
	resolveHeaderProtectionKey(ctx, db, cfg, awgParams)
	cpEnabled, cpVal := resolveContentPadding(ctx, db, cfg)

	p, err := resolveClientConfigParameters(awgConn, cpEnabled, cpVal)
	if err != nil {
		return "", "", err
	}

	preAssignmentHookMu.RLock()
	hook := preAssignmentLockHookForTest
	preAssignmentHookMu.RUnlock()
	if hook != nil {
		hook()
	}

	s.assignmentMu.Lock()
	defer s.assignmentMu.Unlock()
	// The persisted-lease recovery sweep is store-wide maintenance: its writes
	// repair OTHER claims and must keep their own authority and repair duties
	// without joining (or failing) the add operation that happened to trigger
	// it. The requesting connection's own renderer write below stays inside
	// its caller's scope. Cancellation and deadlines are preserved.
	if err := reservePersistedClientIPs(database.WithoutPeerRuntimeScope(ctx), db, s.ipam); err != nil {
		return "", "", fmt.Errorf("restore client IP assignments: %w", err)
	}

	refreshedConn, keysAlreadyPersisted, err := refreshAndAdoptPersistedConnection(ctx, db, user, awgConn, isExplicit, p)
	if err != nil {
		return "", "", err
	}
	awgConn = refreshedConn

	// The credential about to be rendered must belong to the requesting
	// principal. A same-row owner transfer leaves the row's client_params (and
	// therefore its private key) intact, so the current row owner is NOT a
	// sufficient check: the durable principal record decides (issue #408).
	// This is the common boundary every config consumer reaches.
	if err := refuseForeignCredential(ctx, db, p.clientPub, user.ID); err != nil {
		return "", "", err
	}

	clientParams := buildClientParams(awgConn, p)
	i1, err := resolvePortalI1(ctx, cfg, clientParams)
	if err != nil {
		return "", "", err
	}
	awgParams.I1 = i1
	_, hadLease := s.ipam.GetAssignedIP(p.clientPub)
	assignedIP, err := s.resolveAssignedIP(clientParams, cfg, p.clientPub)
	if err != nil {
		return "", "", err
	}
	delete(clientParams, "config_regeneration_required")
	delete(clientParams, "quarantined_ip_collision")
	clientParams["assigned_ip"] = assignedIP

	// A keypair this render just minted belongs to the requesting principal
	// from this instant. Record it durably BEFORE the configuration can be
	// returned, so a later owner change of this row cannot re-issue it: the
	// attribute is recorded at the write that creates it, never inferred from
	// a scoped query's omission (issue #408). An adopted key is not
	// recorded here; its principal was decided when it was minted.
	if p.freshKey && db != nil {
		if err := db.RecordPeerCredentialPrincipals(ctx, map[string]string{p.clientPub: user.ID}); err != nil {
			// Nothing durable names this client: the binding write is what
			// would have recorded it, and it failed. The lease the allocation
			// step took for this key is therefore capacity this attempt alone
			// consumed, and it must be released with the discarded key — a
			// later attempt mints a different key, so no durable path ever
			// sweeps it (issue #408 F408-10). An address this engine already
			// leased BEFORE the attempt (hadLease) is an existing allocation
			// and is preserved.
			s.releaseUnpersistedLease(p.clientPub, hadLease)
			return "", "", fmt.Errorf("record client credential principal: %w", err)
		}
	}
	if connectionNeedsUpdate(awgConn, keysAlreadyPersisted, assignedIP, i1) {
		if err := s.persistRenderedConnection(ctx, db, user, awgConn, isExplicit, p.clientPub, clientParams, hadLease); err != nil {
			return "", "", err
		}
	} else if awgConn != nil {
		awgConn.ClientID = p.clientPub
		awgConn.ClientParams = clientParams
	}

	ud := &awg.AWGClientUserData{
		ClientName:             user.Username,
		ClientPrivateKey:       p.clientPriv,
		ClientIP:               assignedIP,
		Enabled:                true,
		RekeyAfterTime:         p.rat,
		RekeyTimeout:           p.rt,
		RejectAfterTime:        p.rej,
		KeepaliveTimeout:       p.kt,
		MaxHandshakeAttempts:   p.mha,
		PersistentKeepalive:    p.pk,
		ContentPaddingAddition: p.cpAdd,
	}

	clientMTU := resolveClientMTU(awgConn, awgParams)

	dns1, dns2 := defaultClientDNSServers()
	configStr := awg.RenderClientConfig(
		p.clientPriv,
		assignedIP,
		portalPub,
		"", // psk
		endpointStr,
		dns1,
		dns2,
		clientMTU,
		awgParams,
		ud,
	)

	filename := fmt.Sprintf("amnezia-portal-%s.conf", user.Username)
	if isExplicit && awgConn != nil && awgConn.Name != "" {
		filename = fmt.Sprintf("%s.conf", awgConn.Name)
	}
	return configStr, filename, nil
}

func refreshAndAdoptPersistedConnection(
	ctx context.Context,
	db *database.DB,
	user *models.User,
	awgConn *models.UserConnection,
	isExplicit bool,
	p *clientConfigParameters,
) (*models.UserConnection, bool, error) {
	if awgConn != nil && awgConn.ID != "" {
		freshConn, err := db.GetConnection(ctx, awgConn.ID)
		if err != nil {
			return nil, false, fmt.Errorf("failed to get connection: %w", err)
		}
		if freshConn == nil {
			return nil, false, errors.New("connection was removed")
		}
		keysAlreadyPersisted := false
		if freshConn.ClientID != "" {
			if priv := getStringParam(freshConn.ClientParams, "client_private_key"); priv != "" {
				keysAlreadyPersisted = true
				if awgConn.ClientID == "" || getStringParam(awgConn.ClientParams, "client_private_key") == "" {
					p.clientPub = freshConn.ClientID
					p.clientPriv = priv
					// This key already belonged to the row: its principal was
					// decided when it was minted, so it is never re-recorded for
					// the current requester (issue #408).
					p.freshKey = false
					adoptTimingParams(p, freshConn.ClientParams)
				}
			}
		}
		return freshConn, keysAlreadyPersisted, nil
	}
	if awgConn == nil && !isExplicit {
		if found := findAWGConnection(ctx, db, user); found != nil {
			return nil, false, ErrConnectionCreatedConcurrently
		}
	}
	return awgConn, false, nil
}

func adoptTimingParams(p *clientConfigParameters, params map[string]any) {
	if tr := getTimingParam(params, "rekey_after_time"); tr != nil {
		p.rat = tr
	}
	if tr := getTimingParam(params, "rekey_timeout"); tr != nil {
		p.rt = tr
	}
	if tr := getTimingParam(params, "reject_after_time"); tr != nil {
		p.rej = tr
	}
	if tr := getTimingParam(params, "keepalive_timeout"); tr != nil {
		p.kt = tr
	}
	if tr := getTimingParam(params, "max_handshake_attempts"); tr != nil {
		p.mha = tr
	}
	if tr := getTimingParam(params, "persistent_keepalive"); tr != nil {
		p.pk = tr
	}
	if s := getStringParam(params, "content_padding_addition"); s != "" {
		p.cpAdd = &s
	}
}

func connectionNeedsUpdate(awgConn *models.UserConnection, keysAlreadyPersisted bool, assignedIP, i1 string) bool {
	if !keysAlreadyPersisted {
		return true
	}
	if awgConn == nil || awgConn.ClientParams == nil {
		return true
	}
	if getStringParam(awgConn.ClientParams, "assigned_ip") != assignedIP ||
		getStringParam(awgConn.ClientParams, "portal_i1") != i1 {
		return true
	}
	if req, ok := awgConn.ClientParams["config_regeneration_required"].(bool); ok && req {
		return true
	}
	if q, ok := awgConn.ClientParams["quarantined_ip_collision"]; ok && q != nil && q != "" {
		return true
	}
	return false
}

func (s *Service) persistRenderedConnection(
	ctx context.Context,
	db *database.DB,
	user *models.User,
	awgConn *models.UserConnection,
	isExplicit bool,
	clientPub string,
	clientParams map[string]any,
	hadLease bool,
) error {
	if isExplicit && awgConn != nil {
		updates := map[string]any{
			"client_id":     clientPub,
			"client_params": clientParams,
		}
		updated, err := db.UpdateConnection(ctx, awgConn.ID, updates)
		if err != nil || !updated {
			s.releaseUnpersistedLease(clientPub, hadLease)
			if err == nil {
				err = errors.New("connection was removed")
			}
			return fmt.Errorf("failed to update connection: %w", err)
		}
		awgConn.ClientID = clientPub
		awgConn.ClientParams = clientParams
		return nil
	}

	if err := saveOrUpdateAWGConnection(ctx, db, user, awgConn, clientPub, clientParams); err != nil {
		s.releaseUnpersistedLease(clientPub, hadLease)
		return fmt.Errorf("failed to persist client configuration: %w", err)
	}
	if awgConn != nil {
		awgConn.ClientID = clientPub
		awgConn.ClientParams = clientParams
	}
	return nil
}

// releaseUnpersistedLease frees the address this render attempt acquired for a
// key whose configuration was never persisted, and nothing when this engine
// already leased that key an address before the attempt (issue #408 F408-10).
//
// Every failure exit AFTER the allocation step routes through this one
// decision, so a new failure path cannot silently strand capacity: a lease held
// by no client and no durable row is invisible to reservePersistedClientIPs
// (which restores persisted claims), and because a retry mints a different key
// it is never reclaimed. Existing allocations, which hadLease records, are
// preserved.
func (s *Service) releaseUnpersistedLease(clientPub string, hadLease bool) {
	if s.ipam == nil || hadLease {
		return
	}
	_ = s.ipam.Release(clientPub)
}

func resolveClientMTU(awgConn *models.UserConnection, awgParams *awg.AWGParams) string {
	if awgConn != nil && len(awgConn.ClientParams) > 0 {
		if m := getStringParam(awgConn.ClientParams, "mtu"); m != "" {
			return m
		}
	}
	if awgParams != nil && awgParams.MTU != "" {
		return awgParams.MTU
	}
	return "1280"
}

func resolvePortalI1(ctx context.Context, cfg *models.VPNConfig, clientParams map[string]any) (string, error) {
	if err := cfg.ValidateDataPlaneI1Protocol(); err != nil {
		return "", err
	}
	i1, exists := clientParams["portal_i1"]
	if !exists {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("generate portal I1: %w", err)
		}
		mimicryPacketsMu.RLock()
		genFn := generateMimicryPackets
		mimicryPacketsMu.RUnlock()
		packets, err := genFn(ctx, cfg.DataPlaneI1Protocol(), "", nil)
		if err != nil {
			return "", fmt.Errorf("generate portal I1: %w", err)
		}
		genI1, ok := packets["i1"]
		if !ok || genI1 == "" {
			return "", errors.New("empty generator result for portal I1")
		}
		clientParams["portal_i1"] = genI1
		return genI1, nil
	}
	value, ok := i1.(string)
	if !ok || value == "" {
		return "", errors.New("malformed persisted portal I1")
	}
	return value, nil
}

func buildClientParams(awgConn *models.UserConnection, p *clientConfigParameters) map[string]any {
	clientParams := make(map[string]any)
	if awgConn != nil && awgConn.ClientParams != nil {
		for k, v := range awgConn.ClientParams {
			clientParams[k] = v
		}
	}
	updateTimingParam := func(key string, tr *awg.TimingRange) {
		if tr == nil {
			return
		}
		existingVal, exists := clientParams[key]
		if !exists || existingVal == nil {
			clientParams[key] = tr.String()
			return
		}
		parsedExisting, err := awg.ParseTimingRange(existingVal)
		if err != nil || parsedExisting == nil || parsedExisting.Lo != tr.Lo || parsedExisting.Hi != tr.Hi {
			clientParams[key] = tr.String()
		}
	}

	updateTimingParam("rekey_after_time", p.rat)
	updateTimingParam("rekey_timeout", p.rt)
	updateTimingParam("reject_after_time", p.rej)
	updateTimingParam("keepalive_timeout", p.kt)
	updateTimingParam("max_handshake_attempts", p.mha)
	updateTimingParam("persistent_keepalive", p.pk)
	clientParams["client_private_key"] = p.clientPriv
	if p.cpAdd != nil {
		clientParams["content_padding_addition"] = *p.cpAdd
	}
	return clientParams
}

func (s *Service) resolveAssignedIP(clientParams map[string]any, cfg *models.VPNConfig, clientPub string) (string, error) {
	regenerationRequired := false
	if req, ok := clientParams["config_regeneration_required"].(bool); ok && req {
		regenerationRequired = true
	}
	if q, ok := clientParams["quarantined_ip_collision"]; ok && q != nil && q != "" {
		regenerationRequired = true
	}

	if !regenerationRequired {
		if existingVal, ok := clientParams["assigned_ip"]; ok && existingVal != nil {
			if existingStr, ok := existingVal.(string); ok && existingStr != "" {
				parsedIP := net.ParseIP(existingStr)
				if parsedIP != nil && parsedIP.To4() != nil {
					valid := true
					if cfg != nil && cfg.SubnetCIDR != "" {
						if _, cidrNet, err := net.ParseCIDR(cfg.SubnetCIDR); err == nil {
							if !cidrNet.Contains(parsedIP) {
								valid = false
							}
						}
					}
					if valid {
						if s.ipam != nil {
							err := s.ipam.Reserve(parsedIP, clientPub)
							if err == nil {
								return existingStr, nil
							}
							if errors.Is(err, ipam.ErrIPAlreadyAllocated) {
								return "", fmt.Errorf("client %s persisted IP %s conflicts with another client: %w", clientPub, existingStr, err)
							}
						} else {
							return existingStr, nil
						}
					}
				}
			}
		}
	}

	if s.ipam != nil {
		if regenerationRequired {
			_ = s.ipam.Release(clientPub)
		}
		ip, err := s.ipam.Allocate(clientPub)
		if err != nil {
			return "", fmt.Errorf("allocate client IP: %w", err)
		}
		delete(clientParams, "config_regeneration_required")
		delete(clientParams, "quarantined_ip_collision")
		return ip.String(), nil
	}
	return "", errors.New("IP address manager is unavailable")
}

func findAWGConnection(ctx context.Context, db *database.DB, user *models.User) *models.UserConnection {
	conns, err := db.GetConnectionsByUserID(ctx, user.ID)
	if err != nil || len(conns) == 0 {
		return nil
	}

	// Priority 1: Match pending connection created with empty ClientID
	for i := range conns {
		if conns[i].ServerID == 0 && (conns[i].Protocol == "" || models.NormalizeProtocol(conns[i].Protocol) == "awg") && conns[i].ClientID == "" {
			return &conns[i]
		}
	}
	// Priority 2: Match default portal connection
	for i := range conns {
		if conns[i].ServerID == 0 && conns[i].Name == fmt.Sprintf("%s-awg", user.Username) {
			return &conns[i]
		}
	}
	// Priority 3: Pick the most recently created load balancer connection
	var latestLB *models.UserConnection
	for i := range conns {
		if conns[i].ServerID == 0 && (conns[i].Protocol == "" || models.NormalizeProtocol(conns[i].Protocol) == "awg") {
			if latestLB == nil || conns[i].CreatedAt.After(latestLB.CreatedAt) {
				latestLB = &conns[i]
			}
		}
	}
	if latestLB != nil {
		return latestLB
	}

	return nil
}

func saveOrUpdateAWGConnection(ctx context.Context, db *database.DB, user *models.User, awgConn *models.UserConnection, clientPub string, clientParams map[string]any) error {
	if awgConn != nil {
		updates := map[string]any{
			"client_id": clientPub,
		}
		if clientParams != nil {
			updates["client_params"] = clientParams
		}
		updated, err := db.UpdateConnection(ctx, awgConn.ID, updates)
		if err != nil {
			return err
		}
		if !updated {
			return errors.New("connection was removed")
		}
		return nil
	}

	conns, err := db.GetConnectionsByUserID(ctx, user.ID)
	if err != nil {
		return err
	}
	if len(conns) > 0 {
		// User already has connections; do not silently auto-create phantom <username>-awg connection.
		return errors.New("no load balancer connection exists for user with existing connections")
	}

	newConn := &models.UserConnection{
		UserID:       user.ID,
		ServerID:     0,
		Protocol:     "awg",
		ClientID:     clientPub,
		Name:         fmt.Sprintf("%s-awg", user.Username),
		AWGMimicry:   models.AWGMimicryAuto,
		ClientParams: clientParams,
	}
	_, err = db.CreateConnection(ctx, newConn)
	return err
}

func getTimingParam(m map[string]any, key string) *awg.TimingRange {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	tr, err := awg.ParseTimingRange(v)
	if err != nil || tr == nil {
		return nil
	}
	if tr.Lo <= 0 || tr.Hi <= 0 {
		return nil
	}
	return tr
}

func getStringParam(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
