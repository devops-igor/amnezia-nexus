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

var errDNSPilotAuthority = errors.New("SSH DNS pilot authority not established")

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
	if row == nil || row.ID != e.ServerID || row.Host != e.Host || row.SSHPort != e.Port || row.SSHUser != e.User || row.SSHPass != "" {
		return nil, errDNSPilotAuthority
	}
	signer, err := ParsePrivateKey(row.SSHKey, "")
	if err != nil || FingerprintSHA256(signer.PublicKey()) != e.ClientKeyFingerprint {
		return nil, errDNSPilotAuthority
	}
	multi, ok := signer.(gossh.MultiAlgorithmSigner)
	if !ok {
		return nil, errDNSPilotAuthority
	}
	return multi, nil
}

// GetDNSPilot checks out a distinct key-only transport from this pool. It is
// never eligible for the generic row key and does not use TOFU.
func (p *SSHClientPool) GetDNSPilot(ctx context.Context, row *models.Server, e DNSPilotBinding) (*Client, error) {
	if !e.usable() {
		return nil, errDNSPilotAuthority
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
		return errDNSPilotAuthority
	}
	pin, err := store.GetKnownHostFingerprint(ctx, e.ServerID)
	if err != nil || pin != e.HostKeyPin {
		return errDNSPilotAuthority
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
				return errDNSPilotAuthority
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
		return errDNSPilotAuthority
	}
	c.dnsPilotBinding = c.cfg.dnsPilot.binding
	return nil
}

func (c *Client) checkDNSPilotOperation(ctx context.Context, binding DNSPilotBinding) error {
	store, ok := c.cfg.Store.(dnsPilotRowStore)
	if !ok || c.dnsPilotBinding != binding {
		return errDNSPilotAuthority
	}
	row, err := store.GetServer(ctx, binding.ServerID)
	if err != nil || row == nil {
		return errDNSPilotAuthority
	}
	if row.ProviderAbsent() {
		return ErrProviderAbsent
	}
	if _, err := dnsPilotSigner(row, binding); err != nil {
		return err
	}
	return checkDNSPilotPin(ctx, c.cfg.Store, binding)
}

// RunDNSPilot sends a single frame through the usual operation/session path.
// It is intentionally not a second general-purpose SSH command entry point.
func (c *Client) RunDNSPilot(ctx context.Context, binding DNSPilotBinding, frame io.Reader) (string, string, int, error) {
	if binding.ServerID <= 0 || c.dnsPilotBinding != binding {
		return "", "", -1, errDNSPilotAuthority
	}
	ctx, err := c.operationContext(ctx)
	if err != nil {
		return "", "", -1, err
	}
	defer c.startOp()()
	c.mu.Lock()
	transport := c.sshClient
	c.mu.Unlock()
	return RunSession(ctx, transport, "/usr/bin/sudo -n -- /usr/local/sbin/nexus-dns-v1", frame, sessionPolicy{
		rawOutput: true,
		beforeExec: func(ctx context.Context) error {
			return c.checkDNSPilotOperation(ctx, binding)
		},
	})
}
