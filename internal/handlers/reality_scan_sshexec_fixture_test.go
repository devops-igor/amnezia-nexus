package handlers

import (
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

type scanExecReply struct {
	stdout   string
	stderr   string
	exitCode int
}

// scanSSHExecFixture is a real loopback SSH server that accepts session
// channels and answers exec requests with controlled helper replies. It never
// opens direct-tcpip channels, so a fixture test can also assert that the scan
// uses only the bounded server-side helper path.
type scanSSHExecFixture struct {
	mu              sync.Mutex
	commands        []string
	commandsByConn  map[int][]string
	scripts         map[string]string
	seen            chan string
	closed          chan struct{}
	exited          <-chan struct{}
	sessionChannels atomic.Int32
	otherChannels   atomic.Int32
	// Session capacity controls. Values are zero unless a test configures
	// them, so existing fixtures keep accepting every session.
	sessionCap         int
	activeSessions     int
	maxActiveSessions  int
	refusedSessions    int
	refuseNextSessions int
	connSeq            int
	connections        map[int]*scanFixtureConnection
	// loseOpenResponse, when set, selects session OPENs whose reply the peer
	// withholds before dropping the TCP transport instead of accepting or
	// rejecting the channel. It is keyed by connection id and the 1-based
	// session OPEN count on that connection.
	loseOpenResponse func(connID, open int) (time.Duration, bool)
	// refuseOpen, when set, rejects the selected session OPENs with a capacity
	// refusal, keyed the same way. Tests use it to target a specific admission
	// attempt after the scan-start capability observation.
	refuseOpen func(connID, open int) bool
	// capabilityReply answers the scan-start capability observation. Nil uses
	// the default observed reply, so the real preflight handler path runs for
	// every scan fixture and tests can override the reply per scenario.
	capabilityReply func(command, stdin string) scanExecReply
	// connectionSigners overrides the default host key for selected 1-based
	// accepted connections, so a test can present a replaced identity on a
	// later authenticated generation.
	connectionSigners map[int]gossh.Signer
	handshakeSeq      int
	connectionKeys    map[int]string
	defaultSigner     gossh.Signer
}

// scanCapabilityReplyDefault is an observed Ubuntu 24.04-shaped capability
// reply: Python 3.12 linked to OpenSSL 3.0, no native chain API, no hybrid
// offer, the existing CLI openssl available, host present and dig absent.
const scanCapabilityReplyDefault = `{"dig_available":false,"host_available":true,"native_chain_api":false,"native_tls13_x25519":"offered","offers_hybrid_group":"not_offered","openssl_cli_available":true,"openssl_cli_flags":"supported","openssl_cli_legacy_group":"offered","openssl_cli_modern_pq_group":"not_offered","openssl_cli_version":"3.0.13","python3_version":"3.12.3","python_openssl_version":"3.0.13","python_probe":"ok","status":"observed"}`

type scanFixtureConnection struct {
	id        int
	active    int
	closed    chan struct{}
	closeOnce sync.Once
}

func startScanSSHExecFixture(t *testing.T, stall func(string) bool, handle func(command, stdin string) scanExecReply) (*scanSSHExecFixture, netip.AddrPort, gossh.Signer) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	sshAddr := netip.MustParseAddrPort(listener.Addr().String())
	signer := newHandshakeSigner(t)
	fixture := &scanSSHExecFixture{
		scripts:           make(map[string]string),
		commandsByConn:    make(map[int][]string),
		connections:       make(map[int]*scanFixtureConnection),
		connectionSigners: make(map[int]gossh.Signer),
		connectionKeys:    make(map[int]string),
		defaultSigner:     signer,
		seen:              make(chan string, 128),
		closed:            make(chan struct{}, 8),
	}
	exited := make(chan struct{})
	fixture.exited = exited
	go func() {
		defer close(exited)
		var connections sync.WaitGroup
		for {
			conn, err := listener.Accept()
			if err != nil {
				connections.Wait()
				return
			}
			connections.Add(1)
			go func(conn net.Conn) {
				defer connections.Done()
				connCfg, fingerprint := fixture.serverConfigForConnection()
				fixture.serveConnection(conn, connCfg, fingerprint, stall, handle)
				select {
				case fixture.closed <- struct{}{}:
				default:
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			t.Log("SSH exec fixture did not exit before cleanup timeout")
		}
	})
	return fixture, sshAddr, signer
}

func (f *scanSSHExecFixture) newConnection(fingerprint string) *scanFixtureConnection {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.connSeq++
	conn := &scanFixtureConnection{id: f.connSeq, closed: make(chan struct{})}
	f.connections[conn.id] = conn
	if fingerprint != "" {
		f.connectionKeys[conn.id] = fingerprint
	}
	return conn
}

func (f *scanSSHExecFixture) setConnectionHostKey(connID int, signer gossh.Signer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.connectionSigners == nil {
		f.connectionSigners = make(map[int]gossh.Signer)
	}
	f.connectionSigners[connID] = signer
}

func (f *scanSSHExecFixture) serverConfigForConnection() (*gossh.ServerConfig, string) {
	f.mu.Lock()
	f.handshakeSeq++
	connID := f.handshakeSeq
	signer := f.connectionSigners[connID]
	if signer == nil {
		signer = f.defaultSigner
	}
	f.mu.Unlock()
	cfg := &gossh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	return cfg, gossh.FingerprintSHA256(signer.PublicKey())
}

func (f *scanSSHExecFixture) connectionFingerprint(connID int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connectionKeys[connID]
}

func (f *scanSSHExecFixture) serveConnection(conn net.Conn, cfg *gossh.ServerConfig, fingerprint string, stall func(string) bool, handle func(string, string) scanExecReply) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	serverConn, channels, requests, err := gossh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	state := f.newConnection(fingerprint)
	defer func() { _ = serverConn.Close() }()
	go func() {
		_ = serverConn.Wait()
		state.closeOnce.Do(func() { close(state.closed) })
	}()
	go gossh.DiscardRequests(requests)
	var wg sync.WaitGroup
	openIndex := 0
	for next := range channels {
		if next.ChannelType() != "session" {
			f.otherChannels.Add(1)
			_ = next.Reject(gossh.UnknownChannelType, "only exec sessions are supported")
			continue
		}
		openIndex++
		if delay, drop := f.takeOpenDrop(state.id, openIndex); drop {
			// Neither Accept nor Reject is sent: the transport is closed with
			// the OPEN still unanswered.
			if delay > 0 {
				time.Sleep(delay)
			}
			_ = conn.Close()
			break
		}
		if f.takeOpenRefusal(state.id, openIndex) || !f.admitSession(state) {
			_ = next.Reject(gossh.Prohibited, "session capacity reached")
			continue
		}
		f.sessionChannels.Add(1)
		wg.Add(1)
		go func(next gossh.NewChannel) {
			defer wg.Done()
			f.serveSession(state, next, stall, handle)
		}(next)
	}
	wg.Wait()
}

func (f *scanSSHExecFixture) serveSession(state *scanFixtureConnection, next gossh.NewChannel, stall func(string) bool, handle func(string, string) scanExecReply) {
	release := sync.OnceFunc(func() { f.releaseSession(state) })
	defer release()
	channel, requests, err := next.Accept()
	if err != nil {
		return
	}
	defer func() { _ = channel.Close() }()
	for request := range requests {
		if request.Type != "exec" {
			_ = request.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		if gossh.Unmarshal(request.Payload, &payload) != nil {
			_ = request.Reply(false, nil)
			return
		}
		command := payload.Command
		f.recordCommand(state, command)
		if stall != nil && stall(command) {
			_, _ = io.Copy(io.Discard, channel)
			return
		}
		if err := request.Reply(true, nil); err != nil {
			return
		}
		stdin, _ := io.ReadAll(channel)
		f.recordScript(command, string(stdin))
		var reply scanExecReply
		if command == scanner.HostCapabilityCommand {
			reply = scanExecReply{stdout: scanCapabilityReplyDefault}
			if handler := f.capabilityHandler(); handler != nil {
				reply = handler(command, string(stdin))
			}
		} else {
			reply = handle(command, string(stdin))
		}
		if reply.stdout != "" {
			_, _ = io.WriteString(channel, reply.stdout)
		}
		if reply.stderr != "" {
			_, _ = io.WriteString(channel.Stderr(), reply.stderr)
		}
		_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{uint32(reply.exitCode)}))
		// A conforming peer frees its session slot before it reports the
		// terminal channel close, so a client that observes the close also
		// observes the freed capacity.
		release()
		return
	}
}

func (f *scanSSHExecFixture) admitSession(state *scanFixtureConnection) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuseNextSessions > 0 {
		f.refuseNextSessions--
		f.refusedSessions++
		return false
	}
	if f.sessionCap > 0 && state.active >= f.sessionCap {
		f.refusedSessions++
		return false
	}
	state.active++
	f.activeSessions++
	if f.activeSessions > f.maxActiveSessions {
		f.maxActiveSessions = f.activeSessions
	}
	return true
}

func (f *scanSSHExecFixture) releaseSession(state *scanFixtureConnection) {
	f.mu.Lock()
	if state.active > 0 {
		state.active--
	}
	if f.activeSessions > 0 {
		f.activeSessions--
	}
	f.mu.Unlock()
}

func (f *scanSSHExecFixture) setSessionCap(limit int) {
	f.mu.Lock()
	f.sessionCap = limit
	f.mu.Unlock()
}

func (f *scanSSHExecFixture) loseOpenReply(match func(connID, open int) (time.Duration, bool)) {
	f.mu.Lock()
	f.loseOpenResponse = match
	f.mu.Unlock()
}

func (f *scanSSHExecFixture) takeOpenDrop(connID, open int) (time.Duration, bool) {
	f.mu.Lock()
	match := f.loseOpenResponse
	f.mu.Unlock()
	if match == nil {
		return 0, false
	}
	return match(connID, open)
}

func (f *scanSSHExecFixture) takeOpenRefusal(connID, open int) bool {
	f.mu.Lock()
	match := f.refuseOpen
	f.mu.Unlock()
	if match == nil {
		return false
	}
	if !match(connID, open) {
		return false
	}
	f.mu.Lock()
	f.refusedSessions++
	f.mu.Unlock()
	return true
}

func (f *scanSSHExecFixture) refuseSessionOpens(match func(connID, open int) bool) {
	f.mu.Lock()
	f.refuseOpen = match
	f.mu.Unlock()
}

func (f *scanSSHExecFixture) setCapabilityHandler(handler func(command, stdin string) scanExecReply) {
	f.mu.Lock()
	f.capabilityReply = handler
	f.mu.Unlock()
}

func (f *scanSSHExecFixture) capabilityHandler() func(command, stdin string) scanExecReply {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.capabilityReply
}

func (f *scanSSHExecFixture) refuseNextSession() {
	f.mu.Lock()
	f.refuseNextSessions++
	f.mu.Unlock()
}

func (f *scanSSHExecFixture) sessionStats() (active, maxActive, refused int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.activeSessions, f.maxActiveSessions, f.refusedSessions
}

func (f *scanSSHExecFixture) recordCommand(state *scanFixtureConnection, command string) {
	f.mu.Lock()
	f.commands = append(f.commands, command)
	f.commandsByConn[state.id] = append(f.commandsByConn[state.id], command)
	f.mu.Unlock()
	select {
	case f.seen <- command:
	default:
	}
}

func (f *scanSSHExecFixture) connectionCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.connections)
}

func (f *scanSSHExecFixture) commandsForConnection(id int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return helperCommands(f.commandsByConn[id])
}

// helperCommands excludes the scan-start capability observation so existing
// resolve/measure ordering assertions keep their original meaning. Dedicated
// capability tests assert capabilityCommands directly.
func helperCommands(commands []string) []string {
	filtered := make([]string, 0, len(commands))
	for _, command := range commands {
		if command == scanner.HostCapabilityCommand {
			continue
		}
		filtered = append(filtered, command)
	}
	return filtered
}

func (f *scanSSHExecFixture) capabilityCommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var capability []string
	for _, command := range f.commands {
		if command == scanner.HostCapabilityCommand {
			capability = append(capability, command)
		}
	}
	return capability
}

func (f *scanSSHExecFixture) capabilityCommandsForConnection(id int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var capability []string
	for _, command := range f.commandsByConn[id] {
		if command == scanner.HostCapabilityCommand {
			capability = append(capability, command)
		}
	}
	return capability
}

func (f *scanSSHExecFixture) waitConnectionClosed(t *testing.T, id int) {
	t.Helper()
	f.mu.Lock()
	state := f.connections[id]
	f.mu.Unlock()
	if state == nil {
		t.Fatalf("fixture has no connection %d (connections=%d)", id, f.connectionCount())
	}
	select {
	case <-state.closed:
	case <-time.After(3 * time.Second):
		t.Fatalf("connection %d was not closed", id)
	}
}

func (f *scanSSHExecFixture) recordScript(command, stdin string) {
	f.mu.Lock()
	f.scripts[command] = stdin
	f.mu.Unlock()
}

func (f *scanSSHExecFixture) commandsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return helperCommands(f.commands)
}

func (f *scanSSHExecFixture) scriptFor(command string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.scripts[command]
}

func (f *scanSSHExecFixture) countMode(mode string) int {
	count := 0
	for _, command := range f.commandsSnapshot() {
		if scanExecMode(command) == mode {
			count++
		}
	}
	return count
}

func (f *scanSSHExecFixture) waitForCommand(t *testing.T, fragment string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case command := <-f.seen:
			if strings.Contains(command, fragment) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for command containing %q; issued: %v", fragment, f.commandsSnapshot())
		}
	}
}

func scanExecMode(command string) string {
	if command == scanner.HostCapabilityCommand {
		return "capability"
	}
	fields := strings.Fields(command)
	if len(fields) < 3 || fields[0] != "python3" || fields[1] != "-" {
		return ""
	}
	return fields[2]
}

func scanExecArg(command string, index int) string {
	fields := strings.Fields(command)
	if index >= len(fields) {
		return ""
	}
	return strings.Trim(fields[index], "'")
}

func registerScanSSHServer(t *testing.T, db *database.DB, sshAddr netip.AddrPort, signer gossh.Signer) *models.Server {
	t.Helper()
	server := &models.Server{
		Name: "scan-ssh-fixture", Host: sshAddr.Addr().String(), SSHPort: int(sshAddr.Port()),
		SSHUser: "fixture", SSHPass: "fixture-credential",
	}
	id, err := db.CreateServer(t.Context(), server)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	server.ID = id
	if err := db.SaveKnownHostFingerprint(t.Context(), id, gossh.FingerprintSHA256(signer.PublicKey())); err != nil {
		t.Fatalf("save host fingerprint: %v", err)
	}
	return server
}

func scanResolveJSON(t *testing.T, addresses ...string) string {
	t.Helper()
	answers := make([]map[string]string, 0, len(addresses))
	families := map[string]string{"ipv4": "no_data", "ipv6": "no_data"}
	for _, raw := range addresses {
		ip := netip.MustParseAddr(raw)
		family := "ipv4"
		if ip.Is6() {
			family = "ipv6"
		}
		families[family] = "answers"
		answers = append(answers, map[string]string{"address": raw, "family": family})
	}
	encoded, err := json.Marshal(map[string]any{"status": "ok", "answers": answers, "families": families})
	if err != nil {
		t.Fatalf("marshal resolve reply: %v", err)
	}
	return string(encoded)
}

func scanMeasureJSON(t *testing.T, address string, fields map[string]any) string {
	t.Helper()
	family := "ipv4"
	if netip.MustParseAddr(address).Is6() {
		family = "ipv6"
	}
	payload := map[string]any{
		"family":      family,
		"measured_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	for key, value := range fields {
		payload[key] = value
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal measure reply: %v", err)
	}
	return string(encoded)
}

func scanOKFields(connectMS, tlsMS int64, attempts int) map[string]any {
	return map[string]any{
		"status": "ok", "attempts": attempts, "connect_ms": connectMS, "tls_ms": tlsMS,
		"negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true,
		"alpn": "h2", "alpn_h2": true, "cert_valid": true, "cert_chain_bytes": 1200,
	}
}

func scanFamilyUnsupportedFields() map[string]any {
	return map[string]any{"status": "family_unsupported", "attempts": 1, "failure": "family_unsupported"}
}

func scanAddressFromMeasureCommand(command string) string {
	return scanExecArg(command, 4)
}
