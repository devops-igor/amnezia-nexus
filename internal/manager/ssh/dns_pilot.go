package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

// ErrDNSPilotAuthority reports that the enrolled authority no longer holds:
// the row, key, pin or incarnation changed before the command could run. It is
// a refusal taken before dispatch, not an unknown remote outcome.
var ErrDNSPilotAuthority = errors.New("SSH DNS pilot authority not established")

// The contract's fixed commands for one change and for reading it back. They
// run on the enrolled server over the pinned key-only transport; candidate
// bytes only ever travel over stdin.
//
// Two mechanical adaptations from the contract's text are deliberate. The
// `/usr/bin/sudo -n --` prefix supplies the installation-authorized privilege
// because the pilot enrollment refuses a root account and password auth; the
// compose commands carry `cd /srv/nexus-dns &&` because the contract names that
// working directory and the deployment evidence ran them exactly this way. No
// other text is synthesized, and no caller-supplied value is interpolated into
// a command.
const (
	// DNSPilotInstallCandidate writes the candidate to the staging path.
	DNSPilotInstallCandidate = "/usr/bin/sudo -n -- install -m 0644 /dev/stdin /srv/nexus-dns/staging/poc.nexus.test.zone.next"
	// DNSPilotCheckCandidate runs the image's own zone checker in a throwaway
	// container; the serving container is not touched.
	DNSPilotCheckCandidate = "cd /srv/nexus-dns && /usr/bin/sudo -n -- docker compose run --rm --no-deps --pull never --entrypoint named-checkzone -v /srv/nexus-dns/staging:/candidate:ro dns poc.nexus.test. /candidate/poc.nexus.test.zone.next"
	// DNSPilotInstallConfig copies the checked bytes beside the published file.
	DNSPilotInstallConfig = "/usr/bin/sudo -n -- install -m 0644 /srv/nexus-dns/staging/poc.nexus.test.zone.next /srv/nexus-dns/config/poc.nexus.test.zone.next"
	// DNSPilotPublishCandidate renames complete bytes into the published path.
	DNSPilotPublishCandidate = "/usr/bin/sudo -n -- mv -f /srv/nexus-dns/config/poc.nexus.test.zone.next /srv/nexus-dns/config/poc.nexus.test.zone"
	// DNSPilotRecreate is the one Compose apply.
	DNSPilotRecreate = "cd /srv/nexus-dns && /usr/bin/sudo -n -- docker compose up -d --no-deps --force-recreate --pull never --wait --wait-timeout 30 dns"

	// DNSPilotPublishedDigest reads the installed bytes' digest.
	DNSPilotPublishedDigest = "sha256sum /srv/nexus-dns/config/poc.nexus.test.zone"
	// DNSPilotContainerState reads the container's own state and health.
	DNSPilotContainerState = "cd /srv/nexus-dns && /usr/bin/sudo -n -- docker compose ps --all --format json dns"
	// DNSPilotApexAnswer asks the resolver for the apex A record.
	DNSPilotApexAnswer = "cd /srv/nexus-dns && /usr/bin/sudo -n -- docker compose exec -T dns dig @127.0.0.1 poc.nexus.test. A +norecurse +time=1 +tries=1"
	// DNSPilotSerialAnswer asks the resolver for the apex SOA record.
	DNSPilotSerialAnswer = "cd /srv/nexus-dns && /usr/bin/sudo -n -- docker compose exec -T dns dig @127.0.0.1 poc.nexus.test. SOA +norecurse +time=1 +tries=1"
)

// DNSPilotPublishStep is the index of the rename that publishes bytes. A
// failure before it leaves the previous bytes published; a failure at or after
// it is a post-publication outcome.
const DNSPilotPublishStep = 3

// The contract bounds file/check/read calls at ten seconds and the apply at
// sixty. A timeout is not cancellation proof: the caller still classifies the
// outcome through RunSession.
const (
	DNSPilotCallTimeout  = 10 * time.Second
	DNSPilotApplyTimeout = 60 * time.Second
)

var (
	dnsPilotWriteSteps = []string{
		DNSPilotInstallCandidate, DNSPilotCheckCandidate, DNSPilotInstallConfig,
		DNSPilotPublishCandidate, DNSPilotRecreate,
	}
	dnsPilotReadSteps = []string{
		DNSPilotPublishedDigest, DNSPilotContainerState, DNSPilotApexAnswer, DNSPilotSerialAnswer,
	}
)

// DNSPilotWriteCommands returns the fixed commands for one change, in order.
func DNSPilotWriteCommands() []string { return append([]string(nil), dnsPilotWriteSteps...) }

// DNSPilotReadCommands returns the fixed read-back commands, in order.
func DNSPilotReadCommands() []string { return append([]string(nil), dnsPilotReadSteps...) }

func dnsPilotCommandAllowed(command string) bool {
	for _, known := range dnsPilotWriteSteps {
		if command == known {
			return true
		}
	}
	for _, known := range dnsPilotReadSteps {
		if command == known {
			return true
		}
	}
	return false
}

// DNSPilotBinding is the SSH projection of the validated startup enrollment.
// This package does not load startup configuration or read it from the store.
type DNSPilotBinding struct {
	ServerID             int64
	Host                 string
	Port                 int
	User                 string
	ClientKeyFingerprint string
	HostKeyPin           string
	Incarnation          string
}

type dnsPilotDial struct {
	binding DNSPilotBinding
	signer  gossh.MultiAlgorithmSigner
}

func dnsPilotSigner(row *models.Server, e DNSPilotBinding) (gossh.MultiAlgorithmSigner, error) {
	if !dnsPilotRowIsEnrolled(row, e) {
		return nil, ErrDNSPilotAuthority
	}
	signer, err := ParsePrivateKey(row.SSHKey, "")
	if err != nil || FingerprintSHA256(signer.PublicKey()) != e.ClientKeyFingerprint {
		return nil, ErrDNSPilotAuthority
	}
	multi, ok := signer.(gossh.MultiAlgorithmSigner)
	if !ok {
		return nil, ErrDNSPilotAuthority
	}
	return multi, nil
}

// dnsPilotRowIsEnrolled reports whether the stored row is exactly the enrolled
// identity: same row, host, port, key-only account, and no password.
func dnsPilotRowIsEnrolled(row *models.Server, e DNSPilotBinding) bool {
	return row != nil && row.ID == e.ServerID && row.Host == e.Host && row.SSHPort == e.Port &&
		row.SSHUser == e.User && row.SSHPass == ""
}

// GetDNSPilot checks out a distinct key-only transport from this pool. It is
// never eligible for the generic row key and does not use TOFU.
func (p *SSHClientPool) GetDNSPilot(ctx context.Context, row *models.Server, e DNSPilotBinding) (*Client, error) {
	if !e.usable() {
		return nil, ErrDNSPilotAuthority
	}
	signer, err := dnsPilotSigner(row, e)
	if err != nil {
		return nil, err
	}
	cfg := Config{
		Host: e.Host, Port: e.Port, User: e.User, ServerID: &e.ServerID,
		Store: p.store, ProviderAbsent: row.ProviderAbsent(),
		Timeout: 15 * time.Second, KeepAlivePeriod: p.cfg.KeepAlivePeriod, ReplyTimeout: p.cfg.ReplyTimeout,
		dnsPilot: &dnsPilotDial{binding: e, signer: signer},
	}
	key := fmt.Sprintf("dns-pilot:%s:%s:%s:%s", ServerPoolKey(row), e.ClientKeyFingerprint, e.HostKeyPin, e.Incarnation)
	return p.getOrCreate(ctx, key, cfg)
}

func (e DNSPilotBinding) usable() bool {
	// Do not let NewClient default missing connection fields or use root.
	return e.ServerID > 0 && e.Host != "" && e.Port > 0 && e.Port <= 65535 && e.User != "" &&
		!strings.EqualFold(e.User, "root") && e.Incarnation != "" && e.HostKeyPin != ""
}

func checkDNSPilotPin(ctx context.Context, store HostKeyStore, e DNSPilotBinding) error {
	if store == nil {
		return ErrDNSPilotAuthority
	}
	pin, err := store.GetKnownHostFingerprint(ctx, e.ServerID)
	if err != nil || pin != e.HostKeyPin {
		return ErrDNSPilotAuthority
	}
	return nil
}

// The library tries "none" before the configured methods. Require actual use
// of the sole approved signer too, even against a misconfigured pinned server.
// Keep the underlying algorithm negotiation intact (notably RSA SHA-2).
type dnsPilotProof struct {
	gossh.MultiAlgorithmSigner
	signed atomic.Bool
	pinned atomic.Bool
}

func (p *dnsPilotProof) Sign(r io.Reader, data []byte) (*gossh.Signature, error) {
	sig, err := p.MultiAlgorithmSigner.Sign(r, data)
	p.signed.Store(err == nil)
	return sig, err
}

func (p *dnsPilotProof) SignWithAlgorithm(r io.Reader, data []byte, algorithm string) (*gossh.Signature, error) {
	sig, err := p.MultiAlgorithmSigner.SignWithAlgorithm(r, data, algorithm)
	p.signed.Store(err == nil)
	return sig, err
}

func (d *dnsPilotDial) clientConfig(proof *dnsPilotProof, timeout time.Duration) *gossh.ClientConfig {
	proof.MultiAlgorithmSigner = d.signer
	return &gossh.ClientConfig{
		User: d.binding.User, Timeout: timeout,
		Auth: []gossh.AuthMethod{gossh.PublicKeys(proof)},
		HostKeyCallback: func(_ string, _ net.Addr, key gossh.PublicKey) error {
			if FingerprintSHA256(key) != d.binding.HostKeyPin {
				return ErrDNSPilotAuthority
			}
			proof.pinned.Store(true)
			return nil
		},
	}
}

type dnsPilotRowStore interface {
	GetServer(context.Context, int64) (*models.Server, error)
}

func (c *Client) recordDNSPilotHandshake(proof *dnsPilotProof) error {
	if c.cfg.dnsPilot == nil {
		return nil
	}
	if !proof.pinned.Load() || !proof.signed.Load() {
		return ErrDNSPilotAuthority
	}
	c.dnsPilotBinding = c.cfg.dnsPilot.binding
	return nil
}

func (c *Client) checkDNSPilotOperation(ctx context.Context, binding DNSPilotBinding) error {
	store, ok := c.cfg.Store.(dnsPilotRowStore)
	if !ok || c.dnsPilotBinding != binding {
		return ErrDNSPilotAuthority
	}
	row, err := store.GetServer(ctx, binding.ServerID)
	if err != nil || row == nil {
		return ErrDNSPilotAuthority
	}
	if row.ProviderAbsent() {
		return ErrProviderAbsent
	}
	if _, err := dnsPilotSigner(row, binding); err != nil {
		return err
	}
	return checkDNSPilotPin(ctx, c.cfg.Store, binding)
}

// RunDNSPilotStep runs one of the contract's fixed commands over the pinned
// pilot transport. It is deliberately not a second general-purpose command
// entry point: the command must be one of the enumerated contract steps, and
// the per-operation row/key/pin authority check still runs before exec. stdin
// carries candidate bytes; the command text never contains them.
func (c *Client) RunDNSPilotStep(ctx context.Context, binding DNSPilotBinding, command string, stdin io.Reader) (string, string, int, error) {
	if binding.ServerID <= 0 || c.dnsPilotBinding != binding || !dnsPilotCommandAllowed(command) {
		return "", "", -1, ErrDNSPilotAuthority
	}
	ctx, err := c.operationContext(ctx)
	if err != nil {
		return "", "", -1, err
	}
	defer c.startOp()()
	c.mu.Lock()
	transport := c.sshClient
	c.mu.Unlock()
	return RunSession(ctx, transport, command, stdin, sessionPolicy{
		rawOutput: true,
		beforeExec: func(ctx context.Context) error {
			return c.checkDNSPilotOperation(ctx, binding)
		},
	})
}
