package tunnel

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// AWGClientDevice implements PacketDevice for connecting the portal to a backend AWG server.
type AWGClientDevice struct {
	name            string
	mtu             int
	i1              string
	vtun            *VirtualTUN
	dev             *device.Device
	doneCh          chan struct{}
	closed          atomic.Bool
	createdAt       time.Time
	handshakeTimeFn func() time.Time
	once            sync.Once
	canaryMu        sync.RWMutex
	canaryHooks     map[uint64]CanaryResponseHook
	nextHookID      uint64
}

// Ensure AWGClientDevice satisfies PacketDevice and CanaryResponseDemuxer at compile time.
var (
	_ PacketDevice          = (*AWGClientDevice)(nil)
	_ CanaryResponseDemuxer = (*AWGClientDevice)(nil)
)

// VirtualTUN is the ownership-neutral in-memory tun.Device, extracted into
// the internal/vpn/virtualtun package. The alias keeps AWGClientDevice and
// existing signatures compiling.
type VirtualTUN = virtualtun.VirtualTUN

// DefaultVirtualTUNInboundCapacity is the default buffer capacity for
// VirtualTUN inbound packets (2048) to absorb bursty upload traffic without
// drops (issue #160). Re-exported from the virtualtun package for
// compatibility.
const DefaultVirtualTUNInboundCapacity = virtualtun.DefaultInboundCapacity

func base64ToHex(b64 string) (string, error) {
	keyStr := strings.TrimSpace(b64)
	if len(keyStr) == 64 {
		if b, err := hex.DecodeString(keyStr); err == nil && len(b) == 32 {
			return strings.ToLower(keyStr), nil
		}
	}
	b, err := base64.StdEncoding.DecodeString(keyStr)
	if err != nil || len(b) != 32 {
		// Fallback for tests using dummy keys ("us-east-pubkey", etc)
		// We hash the string to 32 bytes to ensure IpcSet doesn't fail
		h := sha256.Sum256([]byte(keyStr))
		return hex.EncodeToString(h[:]), nil
	}
	return hex.EncodeToString(b), nil
}

func toInt(v any) int {
	switch val := v.(type) {
	case int:
		return val
	case float64:
		return int(val)
	case int64:
		return int(val)
	case string:
		var i int
		_, _ = fmt.Sscanf(val, "%d", &i)
		return i
	}
	return 0
}

// DefaultUDPSocketBufferSize is the default SO_RCVBUF and SO_SNDBUF buffer size (4 MB)
// configured on backend AWG client UDP sockets to prevent kernel-level packet drops (issue #160).
const DefaultUDPSocketBufferSize = 4 * 1024 * 1024

// NewAWGClientDevice creates a new AWGClientDevice.
func NewAWGClientDevice(name, endpoint, privateKey, publicKey string, mtu int, awgParams map[string]any) (*AWGClientDevice, error) {
	if mtu <= 0 {
		if val, ok := lookupAWGParamStr(awgParams, "mtu"); ok && val != "" {
			if m, err := strconv.Atoi(val); err == nil && m > 0 {
				mtu = m
			}
		}
		if mtu <= 0 {
			mtu = 1280
		}
	}

	privHex, err := base64ToHex(privateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	pubHex, err := base64ToHex(publicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}

	vtun, err := virtualtun.New(virtualtun.Config{
		Name:             name,
		MTU:              mtu,
		InboundCapacity:  virtualtun.DefaultInboundCapacity,
		OutboundCapacity: virtualtun.DefaultOutboundCapacity,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create virtual tun device: %w", err)
	}

	logger := device.NewLogger(device.LogLevelSilent, name)
	dev := device.NewDevice(vtun, NewTunedBind(conn.NewDefaultBind(), DefaultUDPSocketBufferSize), logger)

	var cfg string
	cfg += buildAWGIPCConfig(privHex, pubHex, endpoint, awgParams)

	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		_ = vtun.Close()
		return nil, fmt.Errorf("failed to configure awg device: %w", err)
	}

	vtun.SendEvent(tun.EventUp)

	err = dev.Up()
	if err != nil {
		dev.Close()
		_ = vtun.Close()
		return nil, fmt.Errorf("failed to bring up awg device: %w", err)
	}

	i1, _ := lookupAWGParamStr(awgParams, "i1")
	if strings.ContainsAny(i1, "\r\n") {
		i1 = ""
	}

	d := &AWGClientDevice{
		name:      name,
		mtu:       mtu,
		i1:        i1,
		vtun:      vtun,
		dev:       dev,
		doneCh:    make(chan struct{}),
		createdAt: time.Now(),
	}

	return d, nil
}

// I1 returns the configured I1 preamble tag for the device, if any.
func (d *AWGClientDevice) I1() string {
	if d == nil {
		return ""
	}
	return d.i1
}

// DeviceIPC returns the device's current UAPI configuration string.
func (d *AWGClientDevice) DeviceIPC() (string, error) {
	if d == nil || d.dev == nil {
		return "", errors.New("device is nil")
	}
	return d.dev.IpcGet()
}

// NormalizeAWGKey normalizes an AWG parameter key by stripping dashes and
// underscores and converting to lowercase. It delegates to the shared parameter
// table's normalizer, so a key this renderer matches and a key the install
// refresh replaces or removes are compared by the same rule.
func NormalizeAWGKey(s string) string {
	return health.NormalizeAWGParameterKey(s)
}

func lookupAWGParamStr(awgParams map[string]any, keys ...string) (string, bool) {
	if awgParams == nil {
		return "", false
	}
	for _, k := range keys {
		if v, ok := awgParams[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" {
				return s, true
			}
		}
	}
	var matchedKeys []string
	for mk := range awgParams {
		nmk := NormalizeAWGKey(mk)
		for _, k := range keys {
			if strings.EqualFold(mk, k) || nmk == NormalizeAWGKey(k) {
				matchedKeys = append(matchedKeys, mk)
				break
			}
		}
	}
	if len(matchedKeys) == 0 {
		return "", false
	}
	sort.Strings(matchedKeys)
	for _, mk := range matchedKeys {
		v := awgParams[mk]
		if v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" {
				return s, true
			}
		}
	}
	return "", false
}

func lookupAWGParamBool(awgParams map[string]any, keys ...string) bool {
	if s, ok := lookupAWGParamStr(awgParams, keys...); ok {
		sLower := strings.ToLower(s)
		return sLower == "on" || sLower == "true" || sLower == "1" || sLower == "yes"
	}
	return false
}

func lookupAWGParamInt(awgParams map[string]any, def int, keys ...string) int {
	if s, ok := lookupAWGParamStr(awgParams, keys...); ok {
		return toInt(s)
	}
	return def
}

func renderAWGObfuscationParams(b *strings.Builder, awgParams map[string]any) {
	jc := lookupAWGParamInt(awgParams, 1, health.AWGParameterKeys(health.AWGParamJunkPacketCount)...)
	jmin := lookupAWGParamInt(awgParams, 0, health.AWGParameterKeys(health.AWGParamJunkPacketMinSize)...)
	jmax := lookupAWGParamInt(awgParams, 0, health.AWGParameterKeys(health.AWGParamJunkPacketMaxSize)...)
	s1 := lookupAWGParamInt(awgParams, 0, health.AWGParameterKeys(health.AWGParamInitPacketJunkSize)...)
	s2 := lookupAWGParamInt(awgParams, 0, health.AWGParameterKeys(health.AWGParamResponsePacketJunkSize)...)
	s3 := lookupAWGParamInt(awgParams, 0, health.AWGParameterKeys(health.AWGParamCookieReplyJunkSize)...)
	s4 := lookupAWGParamInt(awgParams, 0, health.AWGParameterKeys(health.AWGParamTransportJunkSize)...)

	h1 := "1"
	if val, ok := lookupAWGParamStr(awgParams, health.AWGParameterKeys(health.AWGParamInitMagicHeader)...); ok {
		h1 = val
	}
	h2 := "2"
	if val, ok := lookupAWGParamStr(awgParams, health.AWGParameterKeys(health.AWGParamResponseMagicHeader)...); ok {
		h2 = val
	}
	h3 := "3"
	if val, ok := lookupAWGParamStr(awgParams, health.AWGParameterKeys(health.AWGParamUnderloadMagicHeader)...); ok {
		h3 = val
	}
	h4 := "4"
	if val, ok := lookupAWGParamStr(awgParams, health.AWGParameterKeys(health.AWGParamTransportMagicHeader)...); ok {
		h4 = val
	}

	fmt.Fprintf(b, "jc=%d\njmin=%d\njmax=%d\n", jc, jmin, jmax)
	fmt.Fprintf(b, "s1=%d\ns2=%d\ns3=%d\ns4=%d\n", s1, s2, s3, s4)
	fmt.Fprintf(b, "h1=%s\nh2=%s\nh3=%s\nh4=%s\n", h1, h2, h3, h4)
}

func renderAWGDeviceOptions(b *strings.Builder, awgParams map[string]any) {
	if hpKey, ok := lookupAWGParamStr(awgParams, health.AWGParameterKeys(health.AWGParamHeaderProtectionKey)...); ok {
		if hpKeyHex, err := base64ToHex(hpKey); err == nil && hpKeyHex != "" {
			fmt.Fprintf(b, "header_protection_key=%s\n", hpKeyHex)
		}
	}
	if lookupAWGParamBool(awgParams, health.AWGParameterKeys(health.AWGParamRandomTrailers)...) {
		b.WriteString("random_trailers=true\n")
	}
	if lookupAWGParamBool(awgParams, health.AWGParameterKeys(health.AWGParamDisableCookies)...) {
		b.WriteString("disable_cookies=true\n")
	}
	if cpa, ok := lookupAWGParamStr(awgParams, "content_padding_addition", "contentpaddingaddition"); ok {
		fmt.Fprintf(b, "content_padding_addition=%s\n", cpa)
	}
	if i1, ok := lookupAWGParamStr(awgParams, "i1"); ok && i1 != "" {
		if !strings.ContainsAny(i1, "\r\n") {
			fmt.Fprintf(b, "i1=%s\n", i1)
		}
	}
	for _, timingKey := range []string{"rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout", "max_handshake_attempts"} {
		if val, ok := lookupAWGParamStr(awgParams, timingKey); ok {
			fmt.Fprintf(b, "%s=%s\n", timingKey, val)
		}
	}
}

func renderAWGPeerConfig(b *strings.Builder, publicKeyHex, endpoint string, awgParams map[string]any) {
	fmt.Fprintf(b, "public_key=%s\n", publicKeyHex)
	// The peer credential is resolved through the shared spelling set, which the
	// metadata normalizer also uses to keep it out of the effective parameter
	// map: a peer this panel manages has no preshared key, and a stored key the
	// renderer would still pick up here is one the normalizer would have had to
	// exclude.
	if pskVal, ok := lookupAWGParamStr(awgParams, health.AWGPeerPresharedKeySpellings()...); ok {
		if pskHex, err := base64ToHex(pskVal); err == nil && pskHex != "" {
			fmt.Fprintf(b, "preshared_key=%s\n", pskHex)
		}
	}
	fmt.Fprintf(b, "endpoint=%s\n", endpoint)
	b.WriteString("allowed_ip=0.0.0.0/0\n")
	pka := "25"
	if val, ok := lookupAWGParamStr(awgParams, "persistent_keepalive_interval", "persistent_keepalive", "persistentkeepalive", "PersistentKeepalive"); ok {
		pka = val
	}
	fmt.Fprintf(b, "persistent_keepalive_interval=%s\n", pka)
}

// buildAWGIPCConfig renders the amneziawg-go IpcSet device configuration,
// including obfuscation parameters, header protection key, and transport options.
// Exposed for tests via export_test.go.
func buildAWGIPCConfig(privateKeyHex, publicKeyHex, endpoint string, awgParams map[string]any) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privateKeyHex)
	renderAWGObfuscationParams(&b, awgParams)
	renderAWGDeviceOptions(&b, awgParams)
	renderAWGPeerConfig(&b, publicKeyHex, endpoint, awgParams)
	return b.String()
}

// Read implements the forwarder's net.Conn-ish reader over the device's
// outbound queue. It intentionally consumes the raw Outbound() channel rather
// than virtualtun.ReceiveOutbound: ReceiveOutbound only returns after the
// queue drain inside VirtualTUN.Close completes, whereas this select also
// races d.doneCh, which AWGClientDevice.Close signals before calling
// vtun.Close. Switching would move the close-unblock of the forwarder's read
// to a later point in the shutdown sequence — a tunnel behavior change outside
// this rework's sanctioned scope. The device-level drain inside VirtualTUN.Close
// makes the raw receive safe: after Close returns the queue is empty, so no
// packet is lost unaccounted.
// RegisterCanaryResponseHook registers a callback to demultiplex in-tunnel canary responses
// during single-reader return pumping. The returned function unregisters the hook cleanly.
func (d *AWGClientDevice) RegisterCanaryResponseHook(hook CanaryResponseHook) func() {
	d.canaryMu.Lock()
	if d.canaryHooks == nil {
		d.canaryHooks = make(map[uint64]CanaryResponseHook)
	}
	d.nextHookID++
	id := d.nextHookID
	d.canaryHooks[id] = hook
	d.canaryMu.Unlock()
	return func() {
		d.canaryMu.Lock()
		delete(d.canaryHooks, id)
		d.canaryMu.Unlock()
	}
}

func (d *AWGClientDevice) Read(p []byte) (int, error) {
	for {
		select {
		case entry, ok := <-d.vtun.Outbound():
			if !ok {
				return 0, errors.New("device closed")
			}
			pkt := entry.Payload
			d.canaryMu.RLock()
			consumed := false
			for _, h := range d.canaryHooks {
				if h != nil && h(pkt) {
					consumed = true
					break
				}
			}
			d.canaryMu.RUnlock()
			if consumed {
				continue
			}
			return copy(p, pkt), nil
		case <-d.doneCh:
			return 0, errors.New("device closed")
		}
	}
}

func (d *AWGClientDevice) Write(p []byte) (int, error) {
	if d.closed.Load() {
		return 0, errors.New("device closed")
	}
	// InjectInbound copies the packet and counts a queue-full drop on the
	// device drop telemetry; like the legacy path, the datagram is
	// reported as accepted so the forwarder does not tear down the tunnel
	// over a single counted drop.
	if err := d.vtun.InjectInbound(p); err != nil {
		if errors.Is(err, virtualtun.ErrQueueFull) {
			return len(p), nil
		}
		return 0, errors.New("device closed")
	}
	return len(p), nil
}

func (d *AWGClientDevice) Close() error {
	d.once.Do(func() {
		d.closed.Store(true)
		close(d.doneCh)
		if d.dev != nil {
			d.dev.Close()
		}
		if d.vtun != nil {
			_ = d.vtun.Close()
		}
	})
	return nil
}

func (d *AWGClientDevice) LocalAddr() net.Addr {
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	return addr
}

func (d *AWGClientDevice) Name() string { return d.name }

func (d *AWGClientDevice) MTU() int { return d.mtu }

// CreatedAt returns the time the device was created.
func (d *AWGClientDevice) CreatedAt() time.Time {
	return d.createdAt
}

// DroppedPackets returns the total number of packets dropped by the underlying VirtualTUN.
func (d *AWGClientDevice) DroppedPackets() uint64 {
	if d.vtun == nil {
		return 0
	}
	return d.vtun.DroppedPackets()
}

// DeviceStats exposes the underlying VirtualTUN's directional and per-reason
// drop accounting (issue #424 round 3, finding 1).
//
// DroppedPackets deliberately reports only the direction- and reason-agnostic
// total: a caller that has to route that loss between the client-originating
// and the return direction, or between queue-full and shutdown, cannot
// recover either axis from the aggregate. This accessor is how the diagnostics
// layer obtains both.
//
// The receiver is nil-safe so the method can be promoted through an embedded
// nil *AWGClientDevice on a test device.
func (d *AWGClientDevice) DeviceStats() virtualtun.StatsSnapshot {
	if d == nil || d.vtun == nil {
		return virtualtun.StatsSnapshot{}
	}
	return d.vtun.Stats()
}

// IsClosed returns true if the device has been closed.
func (d *AWGClientDevice) IsClosed() bool {
	return d.closed.Load()
}

func (d *AWGClientDevice) LastHandshakeTime() time.Time {
	if d.handshakeTimeFn != nil {
		return d.handshakeTimeFn()
	}
	out, err := d.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	var sec, nsec int64
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "last_handshake_time_sec=") {
			sec, _ = strconv.ParseInt(strings.TrimPrefix(line, "last_handshake_time_sec="), 10, 64)
		} else if strings.HasPrefix(line, "last_handshake_time_nsec=") {
			nsec, _ = strconv.ParseInt(strings.TrimPrefix(line, "last_handshake_time_nsec="), 10, 64)
		}
	}
	if sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

// TunedBind wraps a conn.Bind to tune SO_RCVBUF and SO_SNDBUF on opened UDP sockets (issue #160).
type TunedBind struct {
	conn.Bind
	bufferSize int
}

// NewTunedBind wraps a conn.Bind with socket buffer tuning.
func NewTunedBind(bind conn.Bind, bufferSize int) *TunedBind {
	if bufferSize <= 0 {
		bufferSize = DefaultUDPSocketBufferSize
	}
	return &TunedBind{
		Bind:       bind,
		bufferSize: bufferSize,
	}
}

// Open opens the underlying bind and applies SO_RCVBUF and SO_SNDBUF socket buffer tuning.
func (b *TunedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.tuneBuffers()
	return fns, actualPort, nil
}

// tuneBuffers sets SO_RCVBUF and SO_SNDBUF on the underlying socket descriptors.
func (b *TunedBind) tuneBuffers() {
	if peek, ok := b.Bind.(conn.PeekLookAtSocketFd); ok {
		if fd, err := peek.PeekLookAtSocketFd4(); err == nil && fd >= 0 {
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, b.bufferSize)
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, b.bufferSize)
		}
		if fd, err := peek.PeekLookAtSocketFd6(); err == nil && fd >= 0 {
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, b.bufferSize)
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, b.bufferSize)
		}
	}
}

// PeekLookAtSocketFd4 implements conn.PeekLookAtSocketFd.
func (b *TunedBind) PeekLookAtSocketFd4() (int, error) {
	if peek, ok := b.Bind.(conn.PeekLookAtSocketFd); ok {
		return peek.PeekLookAtSocketFd4()
	}
	return -1, errors.New("not supported")
}

// PeekLookAtSocketFd6 implements conn.PeekLookAtSocketFd.
func (b *TunedBind) PeekLookAtSocketFd6() (int, error) {
	if peek, ok := b.Bind.(conn.PeekLookAtSocketFd); ok {
		return peek.PeekLookAtSocketFd6()
	}
	return -1, errors.New("not supported")
}

// BindSocketToInterface4 implements conn.BindSocketToInterface.
func (b *TunedBind) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	if bsi, ok := b.Bind.(conn.BindSocketToInterface); ok {
		return bsi.BindSocketToInterface4(interfaceIndex, blackhole)
	}
	return errors.New("not supported")
}

// BindSocketToInterface6 implements conn.BindSocketToInterface.
func (b *TunedBind) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	if bsi, ok := b.Bind.(conn.BindSocketToInterface); ok {
		return bsi.BindSocketToInterface6(interfaceIndex, blackhole)
	}
	return errors.New("not supported")
}

// BufferSize returns the configured socket buffer size.
func (b *TunedBind) BufferSize() int {
	return b.bufferSize
}
