package clientawg

import (
	"encoding/hex"
	"errors"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

var (
	ErrPacketTooLarge = errors.New("clientawg: packet exceeds configured MTU")
	ErrClosed         = errors.New("clientawg: device is closed")
	ErrPeerExists     = errors.New("clientawg: peer already exists")
	ErrPeerNotFound   = errors.New("clientawg: peer does not exist")
)

// ClientAWGDevice owns exactly one upstream engine and VirtualTUN. Its lock
// serializes peer mutations, status and shutdown, never blocking plaintext reads.
// Protocol sessions, replay state, timers and roaming remain upstream-owned.
//
//nolint:revive // Stutter is permitted to strictly adhere to task specification
type ClientAWGDevice struct {
	mu        sync.Mutex
	dev       *device.Device
	tun       *virtualtun.VirtualTUN
	publicKey string
	mtu       int
	peers     map[string]Peer
	closed    bool
}

// NewDevice validates the whole snapshot, configures identity, obfuscation and
// peers while the engine is down, then opens its listener. Failure closes all
// owned resources. Upstream errors are intentionally sanitized: IPC errors can
// contain secret configuration values.
func NewDevice(cfg Config) (*ClientAWGDevice, error) {
	return newDevice(cfg, false)
}

// NewDeviceWithSuspendedReadsForTest builds the device with the VirtualTUN's
// inbound reads ALREADY suspended, before device.NewDevice starts the upstream
// TUN reader goroutine. It is TEST-ONLY and changes no production behavior:
// NewDevice is the only constructor any production path uses.
//
// The suspension has to be armed at construction time, not afterwards. The
// upstream reader (started inside device.NewDevice, see device.go:374) spends
// essentially all its life parked inside VirtualTUN.Read, already past the
// gate at the top of Read and blocked on the inbound channel. Arming the gate
// after NewDevice returns therefore does not reach it, and it dequeues the
// next injected packet immediately, which is what makes inbound occupancy,
// inbound peak and Close-drain assertions non-deterministic.
//
// A test that needs deterministic inbound queue state must use this
// constructor. The read gate is armed before upstream workers start.
func NewDeviceWithSuspendedReadsForTest(cfg Config) (*ClientAWGDevice, error) {
	return newDevice(cfg, true)
}

func newDevice(cfg Config, suspendReads bool) (*ClientAWGDevice, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	var vtun *virtualtun.VirtualTUN
	var err error
	if suspendReads {
		vtun, err = virtualtun.NewSuspendedForTest(cfg.TUN)
	} else {
		vtun, err = virtualtun.New(cfg.TUN)
	}
	if err != nil {
		return nil, errors.New("clientawg: cannot create virtual TUN")
	}
	dev := device.NewDevice(vtun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(cfg.ipc()); err != nil {
		dev.Close()
		return nil, errors.New("clientawg: upstream configuration failed")
	}
	d := &ClientAWGDevice{dev: dev, tun: vtun, publicKey: cfg.PublicKey, mtu: cfg.TUN.MTU, peers: make(map[string]Peer, len(cfg.Peers))}
	for _, peer := range cfg.Peers {
		d.peers[peer.PublicKey] = peer
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, errors.New("clientawg: upstream listener startup failed")
	}
	return d, nil
}

// AddPeer authorizes a new identity; neither existing keys nor assigned IPs can
// be reassigned implicitly. Callers remain responsible for policy eligibility.
func (d *ClientAWGDevice) AddPeer(peer Peer) error { return d.setPeer(peer, false) }

// UpdatePeer replaces the assigned IP of an existing identity. It cannot steal
// another peer's address. Upstream retains ownership of the peer's protocol state.
func (d *ClientAWGDevice) UpdatePeer(peer Peer) error { return d.setPeer(peer, true) }

func (d *ClientAWGDevice) setPeer(peer Peer, update bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	if err := validatePeer(peer, d.publicKey); err != nil {
		return err
	}
	_, exists := d.peers[peer.PublicKey]
	if update && !exists {
		return ErrPeerNotFound
	}
	if !update && exists {
		return ErrPeerExists
	}
	for key, p := range d.peers {
		if key != peer.PublicKey && p.AllowedIP == peer.AllowedIP {
			return errors.New("clientawg: assigned IP already belongs to another peer")
		}
	}
	if err := d.dev.IpcSet(peerIPC(peer)); err != nil {
		return errors.New("clientawg: upstream peer update failed")
	}
	d.peers[peer.PublicKey] = peer
	return nil
}

// RemovePeer removes protocol state and the allowed address. Repeated removal
// returns ErrPeerNotFound; malformed keys never reach the upstream IPC parser.
func (d *ClientAWGDevice) RemovePeer(publicKey string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	key, err := decodeKey(publicKey)
	if err != nil {
		return err
	}
	if _, exists := d.peers[publicKey]; !exists {
		return ErrPeerNotFound
	}
	if err := d.dev.IpcSet("public_key=" + hex.EncodeToString(key) + "\nremove=true\n"); err != nil {
		return errors.New("clientawg: upstream peer removal failed")
	}
	delete(d.peers, publicKey)
	return nil
}

// Close is idempotent. It waits for upstream shutdown and unblocks plaintext
// receivers through the engine-owned VirtualTUN closure.
func (d *ClientAWGDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		d.dev.Close()
	}
	return nil
}

// ReceiveOutboundPacket returns an authenticated plaintext packet from a
// client together with the authorization stamp the TUN write boundary
// captured when it was accepted. The payload is a private copy owned by the
// caller. Close interrupts blocked receivers with virtualtun.ErrClosed.
func (d *ClientAWGDevice) ReceiveOutboundPacket() (virtualtun.OutboundPacket, error) {
	return d.tun.ReceiveOutboundPacket()
}

// SetOutboundAuthorizer installs the authorization stamper the upstream
// engine's TUN write path applies to every plaintext packet it emits toward
// Nexus (see virtualtun.Authorizer). The portal device sets it from its
// durable-ownership resolver at construction, before the receive loop starts;
// a device without one (every backend/canary device) enqueues unstamped
// packets exactly as before.
func (d *ClientAWGDevice) SetOutboundAuthorizer(fn virtualtun.Authorizer) {
	d.tun.SetAuthorizer(fn)
}

// HasOutboundAuthorizer reports whether this device stamps its outbound
// plaintext. It exists so a test can prove the production wiring really
// installed the stamper instead of assuming it.
func (d *ClientAWGDevice) HasOutboundAuthorizer() bool { return d.tun.HasAuthorizer() }

// InjectInbound queues a plaintext packet for upstream destination lookup,
// encryption and delivery to a client. The packet is copied before return.
func (d *ClientAWGDevice) InjectInbound(packet []byte) error {
	if len(packet) > d.mtu {
		d.tun.RecordDrop()
		return ErrPacketTooLarge
	}
	return d.tun.InjectInbound(packet)
}

// Stats reports bounded queue depths and loss accounting, including after Close.
func (d *ClientAWGDevice) Stats() virtualtun.StatsSnapshot { return d.tun.Stats() }

// ReadsSuspendedForTest reports whether the test-only inbound read gate is
// armed on this device's VirtualTUN.
func (d *ClientAWGDevice) ReadsSuspendedForTest() bool {
	return d.tun.ReadsSuspendedForTest()
}

// WriteOutboundForTest submits packets to the VirtualTUN outbound queue, the
// path the upstream AWG engine uses to emit authenticated plaintext toward
// Nexus. Production reaches it only through the engine, so this exists purely
// so tests can create the Upstream -> Nexus queue state (including the
// queue-full drops) that the diagnostics surface reports.
func (d *ClientAWGDevice) WriteOutboundForTest(bufs [][]byte, offset int) (int, error) {
	return d.tun.Write(bufs, offset)
}
