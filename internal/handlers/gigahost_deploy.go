package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// Detailed deployment progression status constants.
const (
	DeployStatusDeploying          = "deploying"
	DeployStatusSSHVerifying       = "ssh_verifying"
	DeployStatusInstallingProtocol = "installing_protocol"
	DeployStatusEnablingBackend    = "enabling_backend"
	DeployStatusReady              = "ready"
	DeployStatusFailed             = "failed"
)

// ErrDuplicateServerID is returned when attempting to register an already-registered provider server ID.
var ErrDuplicateServerID = errors.New("duplicate server registration rejected")

// GigahostDeployRequest specifies parameters to onboard a ready Gigahost VPS order as a backend.
type GigahostDeployRequest struct {
	OrderID             string `json:"order_id"`
	ProviderServerID    int64  `json:"provider_server_id,omitempty"`
	AssignedIP          string `json:"assigned_ip,omitempty"`
	SSHUser             string `json:"ssh_user,omitempty"`
	SSHPort             int    `json:"ssh_port,omitempty"`
	SSHPassword         string `json:"ssh_password,omitempty"`
	SSHPrivateKey       string `json:"ssh_key,omitempty"`
	ServerName          string `json:"server_name,omitempty"`
	Protocol            string `json:"protocol,omitempty"` // awg, vless, naive
	Port                string `json:"port,omitempty"`
	EngineProfile       string `json:"engine_profile,omitempty"`
	TLSDomain           string `json:"tls_domain,omitempty"`
	MaxConnections      *int   `json:"max_connections,omitempty"`
	WaitReady           bool   `json:"wait_ready,omitempty"`
	WaitTimeoutSec      int    `json:"wait_timeout_sec,omitempty"`
	ExpectedFingerprint string `json:"expected_fingerprint,omitempty"`
	HostKeyFingerprint  string `json:"host_key_fingerprint,omitempty"`
	ConfirmHostKey      bool   `json:"confirm_host_key,omitempty"`

	// UseOrderCredential asks setup to reload the managed SSH credential the
	// order was placed with, instead of a password or a pasted key. It is
	// explicit so the pre-existing manual/password path stays byte-for-byte
	// unchanged and its "ssh_password or ssh_key is required" refusal still
	// applies to a request that asks for neither.
	UseOrderCredential bool `json:"use_order_credential,omitempty"`
}

// Validate validates required inputs and protocol choice.
func (r *GigahostDeployRequest) Validate() error {
	if strings.TrimSpace(r.OrderID) == "" {
		return errors.New("order_id is required")
	}
	if !r.UseOrderCredential && strings.TrimSpace(r.SSHPassword) == "" && strings.TrimSpace(r.SSHPrivateKey) == "" {
		return errors.New("ssh_password or ssh_key is required")
	}
	proto := r.GetEffectiveProtocol()
	if proto != models.ProtocolAWG && proto != models.ProtocolVLESS && proto != models.ProtocolNaive {
		return fmt.Errorf("unsupported protocol %q: must be awg, vless, or naive", proto)
	}
	return nil
}

// GetEffectiveProtocol returns the normalized protocol, defaulting to awg.
func (r *GigahostDeployRequest) GetEffectiveProtocol() string {
	p := strings.TrimSpace(r.Protocol)
	if p == "" {
		return models.ProtocolAWG
	}
	return models.NormalizeProtocol(p)
}

// GetEffectivePort returns the default port for the protocol if omitted.
func (r *GigahostDeployRequest) GetEffectivePort() string {
	port := strings.TrimSpace(r.Port)
	if port != "" {
		return port
	}
	switch r.GetEffectiveProtocol() {
	case models.ProtocolVLESS, models.ProtocolNaive:
		return "443"
	default:
		return "51820"
	}
}

// GigahostDeployStatus tracks the execution state and diagnostics of a Gigahost VPS onboarding job.
type GigahostDeployStatus struct {
	OrderID          string    `json:"order_id"`
	ProviderServerID int64     `json:"provider_server_id,omitempty"`
	ServerID         int64     `json:"server_id,omitempty"` // Nexus DB server ID
	Status           string    `json:"status"`              // deploying, ssh_verifying, installing_protocol, enabling_backend, ready, failed
	Step             string    `json:"step,omitempty"`
	AssignedIP       string    `json:"assigned_ip,omitempty"`
	Protocol         string    `json:"protocol,omitempty"`
	Port             string    `json:"port,omitempty"`
	Error            string    `json:"error,omitempty"`
	Message          string    `json:"message,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
	// ProviderAbsent reports that the provider's own server inventory has confirmed
	// the server this order registered no longer exists. It is the panel's recorded
	// observation, read from the row - this response performs no provider read to
	// decide it, and an order that registered no panel server reports false.
	ProviderAbsent bool `json:"provider_absent,omitempty"`
}

// SetSSHDialerForTest injects an SSH dialer hook for unit and integration testing.
func (h *Handlers) SetSSHDialerForTest(fn func(context.Context, ssh.Config) (ssh.SSHClient, error)) {
	h.sshDialerHook = fn
}

func (h *Handlers) dialDeploySSH(ctx context.Context, cfg ssh.Config) (ssh.SSHClient, error) {
	if cfg.ProviderAbsent {
		// The deployment resolved to a row the provider's inventory no longer
		// lists. Refuse here as well as in the transport, so the deploy path cannot
		// reach its dialer with an obsolete target.
		return nil, ssh.ErrProviderAbsent
	}
	if h.sshDialerHook != nil {
		return h.sshDialerHook(ctx, cfg)
	}
	return ssh.Dial(ctx, cfg)
}

func (h *Handlers) verifyGigahostVPSReady(
	ctx context.Context,
	client gigahost.Client,
	req GigahostDeployRequest,
	order *GigahostOrderRecord,
) (string, int64, error) {
	assignedIP := strings.TrimSpace(req.AssignedIP)
	providerServerID := req.ProviderServerID
	if providerServerID == 0 && order != nil {
		providerServerID = order.ServerID
	}
	if assignedIP == "" && order != nil {
		assignedIP = order.AssignedIP
	}

	deployStatus, err := client.GetDeployStatus(ctx, req.OrderID)
	if err != nil && !errors.Is(err, gigahost.ErrNotFound) {
		return assignedIP, providerServerID, fmt.Errorf("failed to query gigahost deploy status: %w", err)
	}

	if deployStatus != nil {
		if isGigahostFailed(deployStatus.Status) {
			diag := deployStatus.Error
			if diag == "" {
				diag = "gigahost reported status " + deployStatus.Status
			}
			return assignedIP, providerServerID, fmt.Errorf("vps deployment failed at provider: %s", diag)
		}

		assignedIP, providerServerID = extractDeployIPAndID(deployStatus, assignedIP, providerServerID)

		if !isGigahostReady(deployStatus.Status) {
			if !req.WaitReady {
				return "", providerServerID, nil
			}
			polledStatus, pollErr := h.pollGigahostDeployReady(ctx, client, req.OrderID, req.WaitTimeoutSec)
			if pollErr != nil {
				return assignedIP, providerServerID, pollErr
			}
			if polledStatus == nil {
				return "", providerServerID, nil
			}
			assignedIP, providerServerID = extractDeployIPAndID(polledStatus, assignedIP, providerServerID)
		}
	}

	assignedIP, providerServerID = h.fallbackResolveServerInfo(ctx, client, req.OrderID, assignedIP, providerServerID)
	if assignedIP == "" {
		return "", providerServerID, errors.New("gigahost VPS is ready but no public IP assigned")
	}

	return assignedIP, providerServerID, nil
}

func (h *Handlers) pollGigahostDeployReady(
	ctx context.Context,
	client gigahost.Client,
	orderID string,
	timeoutSec int,
) (*gigahost.DeployStatusResponse, error) {
	maxWait := time.Duration(timeoutSec) * time.Second
	if maxWait <= 0 {
		maxWait = 30 * time.Second
	}
	pollCtx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-pollCtx.Done():
			return nil, nil
		case <-ticker.C:
			st, pollErr := client.GetDeployStatus(pollCtx, orderID)
			if pollErr != nil {
				continue
			}
			if isGigahostFailed(st.Status) {
				return nil, fmt.Errorf("vps deployment failed at provider: %s", st.Error)
			}
			if isGigahostReady(st.Status) {
				return st, nil
			}
		}
	}
}

func (h *Handlers) failDeployStatus(
	ctx context.Context,
	orderID, step string,
	err error,
	providerServerID, nexusServerID int64,
	assignedIP, protocol, port string,
) (*GigahostDeployStatus, error) {
	diagErr := err.Error()
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	_ = h.updateDeployOrderStatus(persistCtx, orderID, DeployStatusFailed, step, diagErr, providerServerID, nexusServerID, assignedIP)
	// Deliberately NO server-keyed backend disable here.
	//
	// Every admission-bearing step already withdraws the backend generation it
	// OBSERVED (failBackendAdmission / quarantineEnrollment), and that withdrawal
	// is the only one entitled to act. A disable keyed by server ID alone would,
	// at this point, hit whatever owns the slot now — which is how an obsolete
	// deployment failure administratively disabled and detached the replacement
	// an operator had just created.
	return &GigahostDeployStatus{
		OrderID:          orderID,
		ProviderServerID: providerServerID,
		ServerID:         nexusServerID,
		Status:           DeployStatusFailed,
		Step:             step,
		AssignedIP:       assignedIP,
		Protocol:         protocol,
		Port:             port,
		Error:            diagErr,
		UpdatedAt:        time.Now().UTC(),
	}, err
}

func isDeployOrderResume(existingServer *models.Server, nexusServerID, providerServerID int64, order *GigahostOrderRecord, req GigahostDeployRequest, assignedIP string) bool {
	return (nexusServerID > 0 && nexusServerID == existingServer.ID) ||
		(order != nil && order.OrderID == req.OrderID && (order.ServerID == providerServerID || strings.EqualFold(order.AssignedIP, assignedIP)))
}

func (h *Handlers) reconcileExistingServerResume(
	ctx context.Context,
	existingServer *models.Server,
	req GigahostDeployRequest,
	fingerprint string,
) error {
	if err := validateFingerprintFormat(fingerprint); err != nil {
		return err
	}
	if err := h.db.BindKnownHostFingerprint(ctx, existingServer.ID, fingerprint); err != nil {
		return err
	}
	if req.SSHPassword != "" || req.SSHPrivateKey != "" {
		if err := h.db.UpdateServerCredentials(ctx, existingServer.ID, req.SSHPassword, req.SSHPrivateKey); err != nil {
			return fmt.Errorf("update SSH credentials: %w", err)
		}
		if req.SSHPassword != "" {
			existingServer.SSHPass = req.SSHPassword
		}
		if req.SSHPrivateKey != "" {
			existingServer.SSHKey = req.SSHPrivateKey
		}
	}
	return nil
}

func (h *Handlers) registerDeployServer(
	ctx context.Context,
	req GigahostDeployRequest,
	order *GigahostOrderRecord,
	nexusServerID, providerServerID int64,
	assignedIP, fingerprint, accountID string,
) (*models.Server, error) {
	if h.db == nil {
		return nil, errors.New("database not available")
	}

	existingServer, registered, err := h.isProviderServerRegistered(ctx, "gigahost", providerServerID)
	if err != nil {
		return nil, fmt.Errorf("failed checking server deduplication: %w", err)
	}

	if registered && existingServer != nil {
		if isDeployOrderResume(existingServer, nexusServerID, providerServerID, order, req, assignedIP) {
			if err := h.reconcileExistingServerResume(ctx, existingServer, req, fingerprint); err != nil {
				return nil, err
			}
			return existingServer, nil
		}
		return nil, fmt.Errorf("%w: gigahost server ID %d is already registered as server %d", ErrDuplicateServerID, providerServerID, existingServer.ID)
	}

	serverName := strings.TrimSpace(req.ServerName)
	if serverName == "" {
		serverName = fmt.Sprintf("Gigahost-%s", req.OrderID)
	}
	sshPort := req.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}
	sshUser := strings.TrimSpace(req.SSHUser)
	if sshUser == "" {
		sshUser = "root"
	}

	// The account the deployment acts for is recorded beside the provider server
	// id, so a later inventory read can only judge this row when it answers for the
	// same account. An empty association is recorded as unknown rather than
	// guessed: the row then stays out of every absence decision.
	newServer := &models.Server{
		Name:    serverName,
		Host:    assignedIP,
		SSHPort: sshPort,
		SSHUser: sshUser,
		SSHPass: req.SSHPassword,
		SSHKey:  req.SSHPrivateKey,
		Protocols: map[string]any{
			"provider":           "gigahost",
			"provider_server_id": providerServerID,
		},
		ProviderAccountID: strings.TrimSpace(accountID),
		CreatedAt:         time.Now().UTC(),
	}
	if newServer.ProviderAccountID == "" {
		slog.Warn("Provider account unknown at registration; this server's existence will not be judged by the provider inventory",
			"provider", gigahostInventoryProvider, "server_id", nexusServerID, "provider_server_id", providerServerID)
	}

	if err := validateFingerprintFormat(fingerprint); err != nil {
		return nil, err
	}
	// The row is created by the writer that asks the order's ending inside the same
	// transaction as the insert. Registration is authorized here, and the account read
	// above is network work: without this the row would be created on the strength of a
	// decision taken before that read returned.
	createdID, err := h.db.CreateDeployedServer(ctx, newServer, fingerprint, req.OrderID)
	if err != nil {
		return nil, fmt.Errorf("failed to register server in database: %w", err)
	}
	newServer.ID = createdID

	return newServer, nil
}

func (h *Handlers) installDeployProtocol(
	ctx context.Context,
	server *models.Server,
	req GigahostDeployRequest,
) (string, error) {
	protocol := req.GetEffectiveProtocol()
	port := req.GetEffectivePort()

	// Ensure Docker prerequisite is bootstrapped for containerized protocols
	if err := h.ensureHostDockerPrerequisite(ctx, server, protocol); err != nil {
		return "", err
	}

	// The prerequisite above is network work: it runs commands over SSH and may bootstrap a
	// package manager. The callers' authorization - the immediate path's ledger re-read, the
	// saved path's fenced journal phase - was taken before that wait began, so it does not
	// speak for the command about to be dispatched. The admission is taken here, at the
	// effect's own boundary, against the same ledger and under the same mutex every
	// retirement writer takes.
	if err := h.db.GigahostOrderAdmitsEffect(ctx, req.OrderID); err != nil {
		return "", err
	}

	protoMgr, err := h.GetProtocolManager(protocol)
	if err != nil {
		return "", fmt.Errorf("protocol manager not found for %s: %w", protocol, err)
	}

	skipProbe := false
	if h.sshDialerHook != nil {
		skipProbe = true
	}

	params := map[string]any{
		"port":                port,
		"port_explicit":       true,
		"preserve_identity":   true,
		"preserve_containers": true,
		"reconcile":           true,
		"docker_bootstrapped": true,
		"skip_probe":          skipProbe,
	}
	if req.EngineProfile != "" {
		params["engine_profile"] = req.EngineProfile
	}
	if req.TLSDomain != "" {
		params["tls_domain"] = req.TLSDomain
	}
	if req.MaxConnections != nil {
		params["max_connections"] = *req.MaxConnections
	}
	if protocol == models.ProtocolVLESS {
		params["vless_options"] = &models.VLESSInstallOptions{
			Port:          port,
			ServerName:    req.TLSDomain,
			EngineProfile: req.EngineProfile,
		}
	} else if protocol == models.ProtocolNaive {
		params["naive_options"] = &models.NaiveInstallOptions{
			Port:   port,
			Domain: req.TLSDomain,
		}
	}

	if err := protoMgr.Install(ctx, server, params); err != nil {
		return "", err
	}

	auditPort, err := h.persistInstalledProtocol(ctx, server.ID, server, protocol, port, req.OrderID)
	if err != nil {
		return "", fmt.Errorf("failed to persist installed protocol: %w", err)
	}
	return auditPort, nil
}

func (h *Handlers) enableDeployBackend(
	ctx context.Context,
	server *models.Server,
	protocol string,
) error {
	if h.vpnSvc == nil {
		return nil
	}

	ctx = context.WithValue(ctx, tunnel.DeployEnrollmentKey, true)
	normProto := models.NormalizeTunnelProtocol(protocol)
	if normProto == models.ProtocolVLESS || normProto == models.ProtocolNaive {
		params, _, _, err := h.resolveInstalledProxyParamsForProto(ctx, server, normProto)
		if err != nil {
			return fmt.Errorf("failed to provision proxy client credentials: %w", err)
		}
		h.vpnSvc.SetPendingEnrollment(server.ID, true)
		opts := []tunnel.BackendTunnelOptions{
			{
				Protocol:       normProto,
				ProtocolParams: params,
			},
		}
		if err := h.vpnSvc.EnableBackendWithConfig(ctx, server.ID, opts...); err != nil {
			h.vpnSvc.SetPendingEnrollment(server.ID, false)
			return err
		}
		// Finding F10: proxies share the durable enrollment marker with AWG but
		// previously had no terminal finalizer, so a proxy was reported ready
		// while still durably quarantined. Qualify with a real authenticated
		// application exchange before reporting ready.
		return h.captureEnabledDeployBackend(server, func(observed *models.BackendTunnel) error {
			return h.qualifyProxyBackendTraffic(ctx, server, observed, normProto)
		})
	}

	h.vpnSvc.SetPendingEnrollment(server.ID, true)
	opts := []tunnel.BackendTunnelOptions{
		{
			Protocol: normProto,
		},
	}
	if err := h.vpnSvc.EnableBackendWithConfig(ctx, server.ID, opts...); err != nil {
		h.vpnSvc.SetPendingEnrollment(server.ID, false)
		return err
	}
	return h.captureEnabledDeployBackend(server, func(*models.BackendTunnel) error {
		return h.qualifyBackendTraffic(ctx, server)
	})
}

// qualifyEnabledDeployBackend captures the backend generation this enablement just
// created and hands it to the protocol's finalizer.
//
// The capture is the point of the function: the finalizer decides admission and
// withdrawal for the generation that was OBSERVED, and reading the tunnel here —
// immediately after the enable that produced it, before any network work — is the
// only place that owner is unambiguous. A later lookup would describe whatever owns
// the server slot by then, which is exactly the owner confusion this guards.
func (h *Handlers) captureEnabledDeployBackend(
	server *models.Server,
	finalize func(observed *models.BackendTunnel) error,
) error {
	observed, err := h.vpnSvc.GetTunnel(server.ID)
	if err != nil || observed == nil {
		return fmt.Errorf("backend tunnel not found for server %d", server.ID)
	}
	return finalize(observed)
}

func (h *Handlers) qualifyBackendTraffic(ctx context.Context, server *models.Server) error {
	if h.vpnSvc == nil {
		return nil
	}
	tun, err := h.vpnSvc.GetTunnel(server.ID)
	if err != nil || tun == nil {
		h.vpnSvc.SetPendingEnrollment(server.ID, false)
		return fmt.Errorf("backend tunnel not found for server %d", server.ID)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	latencyMS, err := h.vpnSvc.ProbeTunnel(probeCtx, tun)
	if err != nil {
		return h.failBackendAdmission(ctx, tun, "backend traffic qualification probe failed", err)
	}

	// Finding F8: Outer handshake is necessary but not sufficient.
	// Verify real data-plane payload forwarding before declaring the backend ready.
	current, err := h.reReadQualifiedTunnel(ctx, tun)
	if err != nil {
		return h.failBackendAdmission(ctx, tun, "backend tunnel disappeared after qualification probe", err)
	}
	if err := h.vpnSvc.ProbeCanary(probeCtx, current); err != nil {
		return h.failCanaryAdmission(ctx, current, err)
	}

	return h.admitQualifiedBackend(ctx, probeCtx, current, latencyMS)
}

// failCanaryAdmission handles an inner-canary error for the observed backend.
//
// The prober already decides whether a verdict still describes the backend that owns
// the slot. A verdict it REFUSED (deleted/re-created row, endpoint or credential
// change, moved state version, administrative disable, canceled exchange) is inert:
// writing disabled/health here would record a FALSE current health state for an
// identity no qualification measured, and the guarded withdrawal would then correctly
// refuse to touch that identity, so nothing could undo the false record.
//
// A genuine payload failure of the backend that still owns its slot keeps the
// established semantics: the health-disable is recorded on that tunnel and the
// withdrawal withdraws the same generation. The version it actually observed is passed
// rather than 0, so even this write is fenced against a concurrent state move.
func (h *Handlers) failCanaryAdmission(
	ctx context.Context,
	observed *models.BackendTunnel,
	canaryErr error,
) error {
	if tunnel.ObsoleteCanary(canaryErr) {
		return h.failBackendAdmission(ctx, observed, "backend traffic qualification became obsolete", canaryErr)
	}
	_ = h.vpnSvc.SetTunnelStatusWithVersion(ctx, observed.ServerID, observed.ID, observed.StateVersion, models.TunnelStatusDisabled, 0)
	return h.failBackendAdmission(ctx, observed, "data-plane payload verification failed", canaryErr)
}

// admitQualifiedBackend commits admission for a backend whose outer handshake AND
// inner canary payload verification both succeeded, and owns the refusal handling.
//
// F14: promotion decides admission authority inside its own transaction, so a setup
// approval revoked during the network work cannot be admitted here. A refusal
// quarantines the enrollment instead of leaving it enabled.
//
// Automatic jobs add one more authority question at this exact point. The policy
// that permitted unattended setup can be turned off while qualification is running,
// and the journal refusal in finishInstall happens AFTER this promotion - so without
// a gate here a backend whose owner lost permission is admitted and left selectable
// behind a job that never claims success. The check is deliberately placed after
// qualification succeeded and immediately before the commit: that is the last moment
// authority can still be withheld without undoing work, and it costs one policy read
// per admitted backend rather than one per probe.
func (h *Handlers) admitQualifiedBackend(
	ctx, probeCtx context.Context,
	observed *models.BackendTunnel,
	latencyMS int64,
) error {
	if pause := h.refuseAutomaticAdmission(ctx); pause != nil {
		return h.failBackendAdmission(ctx, observed, pause.step, errors.New(pause.detail))
	}
	if err := h.vpnSvc.PromoteQualifiedTunnel(probeCtx, observed, latencyMS); err != nil {
		if errors.Is(err, tunnel.ErrTunnelGenerationRetired) {
			return h.failBackendAdmission(ctx, observed, "qualified backend was replaced during qualification", err)
		}
		// The approval, or the order it installs for, lost its authority while this
		// backend was being qualified. Either way the backend must not stay selectable
		// behind a job that will never claim it, so the same withdrawal runs. It is
		// reported as a refusal rather than a probe failure: nothing about the traffic
		// was wrong.
		if errors.Is(err, tunnel.ErrOrderEndedBeforeAdmission) {
			return h.failBackendAdmission(ctx, observed, "backend admission refused: the order ended", err)
		}
		return h.failBackendAdmission(ctx, observed, "failed to commit active status after canary probe", err)
	}
	return nil
}

// refuseAutomaticAdmission asks the current automation policy whether this backend may be
// promoted, for an automatic job only.
//
// It returns the pause diagnosis when the backend must stay out of the pool, and nil when it
// may be admitted. A job without automation provenance is answered nil without consulting
// any policy, so the manual deploy path is untouched.
func (h *Handlers) refuseAutomaticAdmission(ctx context.Context) *installPause {
	intent, ok := automaticAdmissionIntent(ctx)
	if !ok {
		// No automatic job is being admitted on this path: the manual deploy and the
		// direct request path carry no intent, and an unattended-setup setting has no
		// authority over them.
		return nil
	}
	return h.refuseAutomaticEffect(ctx, intent, boundaryHealthyAdmission)
}

// failBackendAdmission withdraws a backend whose admission did not happen and
// returns the reason, so every failure branch of the qualification path leaves the
// same safe state instead of each repeating the cleanup.
//
// The withdrawal keeps the durable enrollment quarantine: the backend is enrolled
// but not qualified, which is exactly what prevents it from being selectable. It
// applies only to the generation the qualification OBSERVED, so a backend that was
// replaced while this ran is left to its own qualification.
func (h *Handlers) failBackendAdmission(ctx context.Context, observed *models.BackendTunnel, reason string, cause error) error {
	h.quarantineEnrollment(ctx, observed)
	return fmt.Errorf("%s: %w", reason, cause)
}

// reReadQualifiedTunnel re-reads the tunnel after the outer probe committed.
//
// ProbeTunnel commits through a version-fenced write, so the snapshot taken before
// it is stale, and Service.ProbeCanary rejects a stale StateVersion. Re-reading is
// therefore part of qualifying the inner canary, not an optional refresh.
//
// The re-read is fenced on the OBSERVED generation: if the row was deleted or its
// identity re-enrolled during the outer probe, this observation no longer describes
// the backend, and the canary must not be run against the replacement's
// credentials.
func (h *Handlers) reReadQualifiedTunnel(ctx context.Context, observed *models.BackendTunnel) (*models.BackendTunnel, error) {
	current, err := h.vpnSvc.GetTunnel(observed.ServerID)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, fmt.Errorf("backend tunnel not found for server %d", observed.ServerID)
	}
	if !models.SameTunnelIdentity(current, observed) {
		return nil, fmt.Errorf("%w: tunnel %d was replaced during qualification", tunnel.ErrTunnelGenerationRetired, observed.ID)
	}
	return current, nil
}

// reportDeployProgress commits one progress report and answers the endpoint when the commit
// was refused because the order has ended.
//
// The report itself is the store's decision (database.RecordGigahostDeployProgress): it is
// written unless it would replace an ending the panel recorded, and that ending survives
// whether or not this caller reads the answer. Escalating it here is what keeps the response
// honest - the deployment reports the step it reached, so continuing to the next effect and
// answering success would describe work the panel has already recorded as finished. The
// refusal reuses failDeployStatus so the ledger's own failed report is attempted and refused
// by the same rule, and the endpoint answers the 409/order_ended a late request gets.
//
// A write that failed for any other reason keeps the pre-existing treatment: progress is a
// narration of the deployment, and the effect boundaries below ask the retirement question
// for themselves.
func (h *Handlers) reportDeployProgress(
	ctx context.Context, orderID, status, step string,
	providerServerID, nexusServerID int64, assignedIP string,
) (*GigahostDeployStatus, error) {
	err := h.updateDeployOrderStatus(ctx, orderID, status, step, "", providerServerID, nexusServerID, assignedIP)
	if err == nil || !errors.Is(err, ErrOrderEnded) {
		return nil, nil
	}
	return h.failDeployStatus(ctx, orderID, retiredOrderReportStep,
		fmt.Errorf("%w: order %s", ErrOrderEnded, orderID),
		providerServerID, nexusServerID, assignedIP, "", "")
}

// DeployGigahostOrder orchestrates the multi-step onboarding of a ready Gigahost VPS into an active VPN backend.
func (h *Handlers) DeployGigahostOrder(ctx context.Context, req GigahostDeployRequest) (*GigahostDeployStatus, error) {
	client, order, nexusServerID, unlock, err := h.beginGigahostDeploy(ctx, req)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// 1. Verify Deployment Status
	assignedIP, providerServerID, err := h.verifyGigahostVPSReady(ctx, client, req, order)
	if err != nil {
		return h.failDeployStatus(ctx, req.OrderID, DeployStatusDeploying, err, providerServerID, nexusServerID, assignedIP, "", "")
	}
	if assignedIP == "" {
		if stopped, stopErr := h.reportDeployProgress(ctx, req.OrderID, DeployStatusDeploying, DeployStatusDeploying,
			providerServerID, nexusServerID, ""); stopped != nil {
			return stopped, stopErr
		}
		return deployingStatus(req.OrderID, providerServerID, nexusServerID), nil
	}

	// 2. SSH Verification & Host Identity Check
	if stopped, stopErr := h.reportDeployProgress(ctx, req.OrderID, DeployStatusSSHVerifying, DeployStatusSSHVerifying,
		providerServerID, nexusServerID, assignedIP); stopped != nil {
		return stopped, stopErr
	}
	req.ProviderServerID = providerServerID
	req, err = h.applyStoredOrderCredential(ctx, req)
	if err != nil {
		return h.failDeployStatus(ctx, req.OrderID, DeployStatusSSHVerifying, err, providerServerID, nexusServerID, assignedIP, "", "")
	}
	fingerprint, err := h.verifyDeploySSHAccess(ctx, assignedIP, req)
	if err != nil {
		return h.failDeployStatus(ctx, req.OrderID, DeployStatusSSHVerifying, fmt.Errorf("SSH verification failed: %w", err), providerServerID, nexusServerID, assignedIP, "", "")
	}

	// 3. Server Registration & Deduplication
	if stopped, stopErr := h.reportDeployProgress(ctx, req.OrderID, DeployStatusInstallingProtocol, "server_registration",
		providerServerID, nexusServerID, assignedIP); stopped != nil {
		return stopped, stopErr
	}
	// SSH verification above waits on the network, and the order can end during that wait.
	// Registration is the first persistent effect of this deployment, so the order question
	// is asked again here, against the ledger rather than the record loaded at entry.
	if stopped, stopErr := h.refuseRetiredOrderBeforeEffect(ctx, req,
		providerServerID, nexusServerID, assignedIP, "server_registration"); stopped != nil {
		return stopped, stopErr
	}
	// 3. Server Registration & Deduplication. The association recorded with the row
	// is the account the provider says owns this server, read from the server
	// itself. A key that cannot see it leaves the association unknown rather than
	// labeling the row with whichever account is configured.
	accountID := h.gigahostServerAccount(ctx, client, providerServerID)
	server, err := h.registerDeployServer(ctx, req, order, nexusServerID, providerServerID, assignedIP, fingerprint, accountID)
	if err != nil {
		return h.failDeployStatus(ctx, req.OrderID, "server_registration", err, providerServerID, nexusServerID, assignedIP, "", "")
	}
	nexusServerID = server.ID
	if stopped, stopErr := h.reportDeployProgress(ctx, req.OrderID, DeployStatusInstallingProtocol, "server_registration",
		providerServerID, nexusServerID, assignedIP); stopped != nil {
		return stopped, stopErr
	}

	return h.installAndEnableDeploy(ctx, req, server, providerServerID, nexusServerID, assignedIP)
}

// beginGigahostDeploy performs the guarded preamble: validate, resolve the client,
// ensure the deploy schema, take the per-order lock and load the order row.
//
// The returned unlock must be deferred by the caller. A nil error with an unsent
// unlock cannot happen: every success path returns a real function.
func (h *Handlers) beginGigahostDeploy(
	ctx context.Context, req GigahostDeployRequest,
) (client gigahost.Client, order *GigahostOrderRecord, nexusServerID int64, unlock func(), err error) {
	if err := req.Validate(); err != nil {
		return nil, nil, 0, nil, err
	}
	client, err = h.getGigahostClient(ctx, nil)
	if err != nil {
		return nil, nil, 0, nil, fmt.Errorf("gigahost client unavailable: %w", err)
	}
	if err := h.ensureGigahostDeploySchema(ctx); err != nil {
		return nil, nil, 0, nil, fmt.Errorf("failed to init deploy schema: %w", err)
	}
	release, ok := h.lockGigahostDeploy(req.OrderID)
	if !ok {
		return nil, nil, 0, nil, fmt.Errorf("deployment already in progress for order %s", req.OrderID)
	}
	order, nexusServerID, _, _, err = h.getDeployOrderByID(ctx, req.OrderID)
	if err != nil {
		release()
		return nil, nil, 0, nil, fmt.Errorf("failed to load order %s: %w", req.OrderID, err)
	}
	// The order may have ended while this dialog was open, so both aliases of this entry
	// ask before any provider read, SSH dial or registration. The refusal is taken under
	// the per-order lock, so it cannot be outrun by a concurrent deployment of the same
	// order and cannot race the write that records the ending.
	if endErr := h.refuseEndedOrder(ctx, req.OrderID); endErr != nil {
		release()
		return nil, nil, 0, nil, endErr
	}
	// The order's onboarding may also have COMPLETED while this dialog was open: a control rendered
	// before the saved installer finished can still be submitted after the backend is admitted and
	// serving, and this path's first effect would be to disable it. Asked here, before anything is
	// read from the provider or written, so the refusal leaves no trace.
	if admittedErr := h.refuseAdmittedOnboarding(ctx, req.OrderID); admittedErr != nil {
		release()
		return nil, nil, 0, nil, admittedErr
	}
	return client, order, nexusServerID, release, nil
}

// installAndEnableDeploy performs steps 4-6: install the selected protocol, enable
// the backend and report the ready state.
func (h *Handlers) installAndEnableDeploy(
	ctx context.Context,
	req GigahostDeployRequest,
	server *models.Server,
	providerServerID, nexusServerID int64,
	assignedIP string,
) (*GigahostDeployStatus, error) {
	// The entry refusal is a snapshot, and the saved installer is not serialized with this attempt:
	// it can finish during the SSH work above. The disable below is the irreversible effect that
	// guard exists to prevent, so the question is asked once more immediately before it.
	if admittedErr := h.refuseAdmittedOnboarding(ctx, req.OrderID); admittedErr != nil {
		return nil, admittedErr
	}
	// 4. Protocol Installation
	if nexusServerID > 0 && h.vpnSvc != nil {
		_ = h.vpnSvc.DisableBackend(ctx, nexusServerID)
	}
	if stopped, stopErr := h.reportDeployProgress(ctx, req.OrderID, DeployStatusInstallingProtocol, DeployStatusInstallingProtocol,
		providerServerID, nexusServerID, assignedIP); stopped != nil {
		return stopped, stopErr
	}
	// Registration above waited on the provider's account read, and each remaining step
	// waits on the host. The order question is therefore asked again before every effect:
	// installing a protocol is remote work on a deployment the panel may already record as
	// gone, and enablement would leave a selectable backend behind it.
	//
	// The install itself asks once more inside installDeployProtocol, after the Docker
	// prerequisite it has to run first: this answer is stale by the time that prerequisite
	// returns, so it cannot authorize the command dispatched after it.
	if stopped, stopErr := h.refuseRetiredOrderBeforeEffect(ctx, req,
		providerServerID, nexusServerID, assignedIP, DeployStatusInstallingProtocol); stopped != nil {
		return stopped, stopErr
	}
	protocol := req.GetEffectiveProtocol()
	port, err := h.installDeployProtocol(ctx, server, req)
	if err != nil {
		if errors.Is(err, ErrOrderEnded) {
			return h.refuseRetiredOrderBeforeEffect(ctx, req,
				providerServerID, nexusServerID, assignedIP, DeployStatusInstallingProtocol)
		}
		return h.failDeployStatus(ctx, req.OrderID, DeployStatusInstallingProtocol, fmt.Errorf("protocol %s installation failed: %w", protocol, err), providerServerID, nexusServerID, assignedIP, protocol, "")
	}

	// 5. Backend Enablement
	if stopped, stopErr := h.reportDeployProgress(ctx, req.OrderID, DeployStatusEnablingBackend, DeployStatusEnablingBackend,
		providerServerID, nexusServerID, assignedIP); stopped != nil {
		return stopped, stopErr
	}
	if stopped, stopErr := h.refuseRetiredOrderBeforeEffect(ctx, req,
		providerServerID, nexusServerID, assignedIP, DeployStatusEnablingBackend); stopped != nil {
		return stopped, stopErr
	}
	if err := h.enableDeployBackend(ctx, server, protocol); err != nil {
		if errors.Is(err, tunnel.ErrProviderAbsent) {
			return nil, err
		}
		// The enablement path already withdrew the backend generation it observed
		// (durable + runtime quarantine, administrative disable, device detach).
		// A second disable keyed only by server ID would withdraw whatever owns
		// the slot NOW, including a replacement the operator created while this
		// deployment was in flight, so it is deliberately not repeated here.
		return h.failDeployStatus(ctx, req.OrderID, DeployStatusEnablingBackend, fmt.Errorf("backend enablement failed: %w", err), providerServerID, nexusServerID, assignedIP, protocol, port)
	}

	// 6. Ready State
	// Enablement ends in traffic qualification, which is the longest network wait in this
	// function. A job may not be reported ready for an order that ended while that probe
	// ran, so the question is asked once more before the terminal report.
	if stopped, stopErr := h.refuseRetiredOrderBeforeEffect(ctx, req,
		providerServerID, nexusServerID, assignedIP, DeployStatusReady); stopped != nil {
		return stopped, stopErr
	}
	if stopped, stopErr := h.reportDeployProgress(ctx, req.OrderID, DeployStatusReady, DeployStatusReady,
		providerServerID, nexusServerID, assignedIP); stopped != nil {
		return stopped, stopErr
	}
	return &GigahostDeployStatus{
		OrderID:          req.OrderID,
		ProviderServerID: providerServerID,
		ServerID:         nexusServerID,
		Status:           DeployStatusReady,
		Step:             DeployStatusReady,
		AssignedIP:       assignedIP,
		Protocol:         protocol,
		Port:             port,
		Message:          "Gigahost VPS successfully onboarded as healthy VPN backend",
		UpdatedAt:        time.Now().UTC(),
	}, nil
}

// GetGigahostDeployStatus returns current deployment status and refreshes from upstream if in-flight.
func (h *Handlers) GetGigahostDeployStatus(ctx context.Context, orderID string) (*GigahostDeployStatus, error) {
	order, nexusServerID, lastError, step, err := h.getDeployOrderByID(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if order == nil {
		return nil, fmt.Errorf("order %s not found", orderID)
	}

	if order.Status == DeployStatusDeploying || order.Status == gigahost.StatusPending || order.Status == gigahost.StatusWaiting {
		client, clientErr := h.getGigahostClient(ctx, nil)
		if clientErr == nil {
			if st, err := client.GetDeployStatus(ctx, orderID); err == nil && st != nil {
				if ip := st.GetIP(); ip != "" && order.AssignedIP == "" {
					order.AssignedIP = ip
				}
				if st.ServerID > 0 && order.ServerID == 0 {
					order.ServerID = st.ServerID
				}
				if isGigahostReady(st.Status) {
					order.Status = DeployStatusReady
				} else if isGigahostFailed(st.Status) {
					order.Status = DeployStatusFailed
					lastError = st.Error
				}
				_ = h.updateDeployOrderStatus(ctx, orderID, order.Status, step, lastError, order.ServerID, nexusServerID, order.AssignedIP)
			}
		}
	}

	// The absence question is asked about the identity the order registered, which for a
	// saved setup that paused after registration is journalled on the intent rather than
	// mirrored onto this ledger row yet.
	registeredServerID := h.registeredServerIDForOrder(ctx, order.OrderID, nexusServerID)

	return &GigahostDeployStatus{
		OrderID:          order.OrderID,
		ProviderServerID: order.ServerID,
		ServerID:         nexusServerID,
		Status:           order.Status,
		Step:             step,
		AssignedIP:       order.AssignedIP,
		Error:            lastError,
		UpdatedAt:        order.UpdatedAt,
		// Either record is enough, and both are the panel's own durable observation: the
		// server row an order registered, and the ledger row the order itself owns. An
		// order that never registered a panel server has no server row to mark, so
		// reading only that record answered "not absent" for a deployment the provider had
		// already stopped listing - the order list would present it as DELETED while this
		// DTO still offered the setup and retry that contact it.
		ProviderAbsent: h.deploymentProviderAbsent(ctx, registeredServerID) || order.ProviderAbsent(),
	}, nil
}

// deploymentProviderAbsent reports whether the provider's own inventory has confirmed
// that the panel server this order registered no longer exists.
//
// The answer is the row's recorded observation, read through the one accessor that
// already owns that question; this function decides nothing about absence. An order that
// registered no panel server reports false, and so does a lookup that failed: absence is
// a positive observation, and an unanswered read is not one. The safe direction is also
// the ordinary one - a row that cannot be shown to be absent keeps its normal treatment.
//
// It deliberately answers only the server-row half. The order-level record is a separate
// fact with its own column, and both callers that need "is any record of absence present"
// combine the two themselves rather than hiding one behind the other.
func (h *Handlers) deploymentProviderAbsent(ctx context.Context, nexusServerID int64) bool {
	if nexusServerID <= 0 || h.db == nil {
		return false
	}
	absent, err := h.db.IsServerProviderAbsent(ctx, nexusServerID)
	if err != nil {
		return false
	}
	return absent
}

// registeredServerIDForOrder resolves the panel server an order registered, for a
// presence question that must not depend on which writer recorded the id.
//
// The onboarding journal mirrors the id onto the order ledger when the install
// completes, while a saved setup journals it on the setup intent at registration and
// may pause for a long time before that. Reading only the ledger therefore answers
// "registered no server" for a deployment whose server is registered, which is how a
// deleted server stayed actionable. The intent is read by the order id the
// registration was made for - never from an address or the provider's own numeric id -
// and a failed lookup falls back to the ledger value, so the ordinary treatment is
// kept rather than an absence invented.
func (h *Handlers) registeredServerIDForOrder(ctx context.Context, orderID string, ledgerServerID int64) int64 {
	if ledgerServerID > 0 || h.db == nil || strings.TrimSpace(orderID) == "" {
		return ledgerServerID
	}
	intent, found, err := h.db.GetGigahostSetupIntent(ctx, orderID)
	if err != nil || !found || intent == nil || intent.NexusServerID <= 0 {
		return ledgerServerID
	}
	return intent.NexusServerID
}
