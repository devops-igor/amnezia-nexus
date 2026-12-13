package router

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// The contract's fixed commands, pinned here as literals rather than read from
// the package constants: a drift in the dispatched text has to fail the test,
// not follow it.
const (
	dnsInstallCandidate = "install -m 0644 /dev/stdin /srv/nexus-dns/staging/poc.nexus.test.zone.next"
	dnsCheckCandidate   = "cd /srv/nexus-dns && docker compose run --rm --no-deps --pull never --entrypoint named-checkzone -v /srv/nexus-dns/staging:/candidate:ro dns poc.nexus.test. /candidate/poc.nexus.test.zone.next"
	dnsInstallConfig    = "install -m 0644 /srv/nexus-dns/staging/poc.nexus.test.zone.next /srv/nexus-dns/config/poc.nexus.test.zone.next"
	dnsPublish          = "mv -f /srv/nexus-dns/config/poc.nexus.test.zone.next /srv/nexus-dns/config/poc.nexus.test.zone"
	dnsRecreate         = "cd /srv/nexus-dns && docker compose up -d --no-deps --force-recreate --pull never --wait --wait-timeout 30 dns"
	dnsReadDigest       = "sha256sum /srv/nexus-dns/config/poc.nexus.test.zone"
	dnsReadContainer    = "cd /srv/nexus-dns && docker compose ps --all --format json dns"
	dnsReadApex         = "cd /srv/nexus-dns && docker compose exec -T dns dig @127.0.0.1 poc.nexus.test. A +norecurse +time=1 +tries=1"
	dnsReadSerial       = "cd /srv/nexus-dns && docker compose exec -T dns dig @127.0.0.1 poc.nexus.test. SOA +norecurse +time=1 +tries=1"

	dnsZoneFixturePath = "/srv/nexus-dns/config/poc.nexus.test.zone"
)

func dnsWriteStep(command string) int {
	for index, known := range []string{dnsInstallCandidate, dnsCheckCandidate, dnsInstallConfig, dnsPublish, dnsRecreate} {
		if command == known {
			return index + 1
		}
	}
	return 0
}

// dnsDockerPeer is an in-process SSH test double that models the fixture's
// Docker and DNS boundary: the published bytes, the container's health and the
// resolver's answers. It executes no command and no resolver; it answers the
// contract's fixed commands so the panel's parsing and sequencing are exercised
// end to end over a real SSH transport.
type dnsDockerPeer struct {
	connections   atomic.Int32
	auth          atomic.Int32
	execs         atomic.Int32
	rejectExec    atomic.Bool
	beforeInstall atomic.Pointer[func()]
	firstFired    atomic.Bool
	authHook      atomic.Pointer[func()]
	openHook      atomic.Pointer[func()]
	replyHook     atomic.Pointer[func(string)]
	pin           string
	port          int

	mu          sync.Mutex
	published   []byte
	served      []byte
	staging     []byte
	config      []byte
	healthy     bool
	commands    []string
	dropped     int
	failed      int
	loseRead    string
	failARead   bool
	failSOARead bool
	unhealthy   bool
	stale       bool
	apex        string // answer override for the apex A record
	serial      string // answer override for the SOA serial
}

// configure mutates the double's model between requests under the same lock the
// command path uses, so a scenario change cannot race a live exchange.
func (p *dnsDockerPeer) configure(mutate func(*dnsDockerPeer)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	mutate(p)
}

func newDNSFixtureKey(t *testing.T) (gossh.Signer, string) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	block, err := gossh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, string(pem.EncodeToMemory(block))
}

// newDNSDockerPeer starts the double on loopback with the fixture's initial
// published zone (serial 1, apex 203.0.113.10) and a healthy container.
func newDNSDockerPeer(t *testing.T, key gossh.PublicKey, allowNone bool) *dnsDockerPeer {
	t.Helper()
	return newDNSDockerPeerUser(t, key, allowNone, "dns-fixture")
}

// newDNSDockerPeerUser pins the account the double accepts. Root is a normal
// enrolled account here; only the key and the pin carry authority.
func newDNSDockerPeerUser(t *testing.T, key gossh.PublicKey, allowNone bool, user string) *dnsDockerPeer {
	t.Helper()
	hostSigner, _ := newDNSFixtureKey(t)
	p := &dnsDockerPeer{
		pin:       gossh.FingerprintSHA256(hostSigner.PublicKey()),
		published: fixtureZone(1, "203.0.113.10"),
		served:    fixtureZone(1, "203.0.113.10"),
		healthy:   true,
	}
	cfg := &gossh.ServerConfig{NoClientAuth: allowNone,
		PublicKeyCallback: func(conn gossh.ConnMetadata, offered gossh.PublicKey) (*gossh.Permissions, error) {
			p.auth.Add(1)
			if hook := p.authHook.Load(); hook != nil {
				(*hook)()
			}
			if conn.User() != user || !bytes.Equal(offered.Marshal(), key.Marshal()) {
				return nil, errors.New("wrong fixture account or signer")
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(hostSigner)
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p.port = l.Addr().(*net.TCPAddr).Port
	done := make(chan struct{})
	go func() {
		defer close(done)
		var workers sync.WaitGroup
		defer workers.Wait()
		for {
			socket, err := l.Accept()
			if err != nil {
				return
			}
			p.connections.Add(1)
			workers.Go(func() { p.serveConn(socket, cfg) })
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		<-done
	})
	return p
}

func fixtureZone(serial int64, apex string) []byte {
	return []byte(fmt.Sprintf("$ORIGIN poc.nexus.test.\n$TTL 30\n@ IN SOA ns.poc.nexus.test. hostmaster.poc.nexus.test. ( %d 60 60 3600 30 )\n"+
		"@ IN NS ns.poc.nexus.test.\nns IN A 127.0.0.1\n@ IN A %s\n", serial, apex))
}

func (p *dnsDockerPeer) serveConn(socket net.Conn, cfg *gossh.ServerConfig) {
	defer func() { _ = socket.Close() }()
	if err := socket.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return
	}
	conn, incoming, globals, err := gossh.NewServerConn(socket, cfg)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	go gossh.DiscardRequests(globals)
	for next := range incoming {
		if hook := p.openHook.Load(); hook != nil {
			(*hook)()
		}
		ch, requests, err := next.Accept()
		if err == nil {
			p.serveSession(ch, requests)
		}
	}
}

func (p *dnsDockerPeer) serveSession(ch gossh.Channel, requests <-chan *gossh.Request) {
	defer func() { _ = ch.Close() }()
	req := <-requests
	if req == nil {
		return
	}
	var exec struct{ Command string }
	p.execs.Add(1)
	if p.rejectExec.Load() || req.Type != "exec" || gossh.Unmarshal(req.Payload, &exec) != nil {
		_ = req.Reply(false, nil)
		return
	}
	if hook := p.beforeInstall.Load(); hook != nil && exec.Command == dnsInstallCandidate && !p.firstFired.Swap(true) {
		(*hook)()
	}
	if err := req.Reply(true, nil); err != nil {
		return
	}
	stdin, err := io.ReadAll(io.LimitReader(ch, 1<<20)) // EOF is part of the contract.
	if err != nil {
		return
	}
	output, mode := p.execute(exec.Command, string(stdin))
	if hook := p.replyHook.Load(); hook != nil {
		(*hook)(exec.Command)
	}
	if mode == dropReply {
		return // The effect happened; the terminal result never arrives.
	}
	if output != "" {
		if _, err := ch.Write([]byte(output)); err != nil {
			return
		}
	}
	var status [4]byte
	if mode == failReply {
		binary.BigEndian.PutUint32(status[:], 1)
	}
	_, _ = ch.SendRequest("exit-status", false, status[:])
}

const (
	okReply   = ""
	failReply = "fail"
	dropReply = "drop"
)

func (p *dnsDockerPeer) execute(command, stdin string) (string, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.commands = append(p.commands, command)
	if step := dnsWriteStep(command); step != 0 {
		return p.write(step, stdin)
	}
	if command == p.loseRead {
		return "", dropReply
	}
	switch command {
	case dnsReadDigest:
		return p.digest()
	case dnsReadContainer:
		return p.container()
	case dnsReadApex:
		out, mode := p.answer("A")
		if p.failARead {
			mode = failReply // Keep convincing stdout but report a nonzero exit.
		}
		return out, mode
	case dnsReadSerial:
		out, mode := p.answer("SOA")
		if p.failSOARead {
			mode = failReply
		}
		return out, mode
	}
	return "", failReply
}

func (p *dnsDockerPeer) write(step int, stdin string) (string, string) {
	if p.failed == step {
		return "fixture step failed\n", failReply
	}
	switch step {
	case 1:
		p.staging = []byte(stdin)
	case 2:
		if _, _, ok := fixtureRecords(p.staging); !ok {
			return "named-checkzone: bad zone\n", failReply
		}
	case 3:
		p.config = append([]byte(nil), p.staging...)
	case 4:
		p.published = append([]byte(nil), p.config...)
	case 5:
		p.served = p.published // Rename replaces the slice, not the running answers.
		p.healthy = !p.unhealthy
	}
	if p.dropped == step {
		return "", dropReply
	}
	return "", okReply
}

func (p *dnsDockerPeer) digest() (string, string) {
	if p.stale {
		return strings.Repeat("0", 64) + "  " + dnsZoneFixturePath + "\n", okReply
	}
	sum := sha256.Sum256(p.published)
	return hex.EncodeToString(sum[:]) + "  " + dnsZoneFixturePath + "\n", okReply
}

func (p *dnsDockerPeer) container() (string, string) {
	health, state := "healthy", "running"
	if !p.healthy {
		health = "starting"
	}
	entry, err := json.Marshal(map[string]string{"Service": "dns", "State": state, "Health": health})
	if err != nil {
		return "", failReply
	}
	return string(entry) + "\n", okReply
}

func (p *dnsDockerPeer) answer(kind string) (string, string) {
	if !p.healthy {
		return "container is not running\n", failReply
	}
	serial, apex, ok := fixtureRecords(p.served)
	if !ok {
		return "", failReply
	}
	if p.apex != "" {
		apex = p.apex
	}
	record := fmt.Sprintf("poc.nexus.test.\t\t30\tIN\t%s\t", kind)
	if kind == "A" {
		record += apex
	} else {
		serialText := strconv.FormatInt(serial, 10)
		if p.serial != "" {
			serialText = p.serial
		}
		record += "ns.poc.nexus.test. hostmaster.poc.nexus.test. " + serialText + " 60 60 3600 30"
	}
	return fmt.Sprintf("; <<>> DiG 9.20 <<>> @127.0.0.1 poc.nexus.test. %s +norecurse\n"+
		";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242\n"+
		";; flags: qr aa ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0\n\n"+
		";; QUESTION SECTION:\n;poc.nexus.test.\t\tIN\t%s\n\n"+
		";; ANSWER SECTION:\n%s\n\n;; Query time: 0 msec\n", kind, kind, record), okReply
}

// fixtureRecords reads the serial and apex address out of zone bytes.
func fixtureRecords(zone []byte) (int64, string, bool) {
	var serial int64
	apex := ""
	for line := range strings.SplitSeq(string(zone), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 7 && fields[2] == "SOA" {
			parsed, err := strconv.ParseInt(fields[6], 10, 64)
			if err != nil {
				return 0, "", false
			}
			serial = parsed
		}
		if len(fields) == 4 && fields[0] == "@" && fields[2] == "A" {
			apex = fields[3]
		}
	}
	return serial, apex, serial > 0 && apex != ""
}

func (p *dnsDockerPeer) observed() ([]string, []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.commands...), append([]byte(nil), p.published...)
}

func (p *dnsDockerPeer) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.commands = nil
}

func (p *dnsDockerPeer) publishedZone() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]byte(nil), p.published...)
}
