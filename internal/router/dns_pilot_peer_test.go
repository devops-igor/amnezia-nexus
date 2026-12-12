package router

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// dnsWirePeer is an in-process SSH test double, not the host helper. It
// validates the concrete transport protocol, then models a single retained ID.
// It never invokes a command, config parser, or resolver.
type dnsWirePeer struct {
	connections atomic.Int32
	auth        atomic.Int32
	execs       atomic.Int32
	rejectExec  atomic.Bool
	authHook    atomic.Pointer[func()]
	openHook    atomic.Pointer[func()]
	mu          sync.Mutex
	lastFrame   string
	intent      string
	admissions  int
	pin         string
	port        int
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

func startDNSWirePeer(t *testing.T, key gossh.PublicKey, allowNone bool) *dnsWirePeer {
	t.Helper()
	hostSigner, _ := newDNSFixtureKey(t)
	p := &dnsWirePeer{pin: gossh.FingerprintSHA256(hostSigner.PublicKey())}
	cfg := &gossh.ServerConfig{NoClientAuth: allowNone,
		PublicKeyCallback: func(conn gossh.ConnMetadata, offered gossh.PublicKey) (*gossh.Permissions, error) {
			p.auth.Add(1)
			if hook := p.authHook.Load(); hook != nil {
				(*hook)()
			}
			if conn.User() != "dns-fixture" || !bytes.Equal(offered.Marshal(), key.Marshal()) {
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

func (p *dnsWirePeer) serveConn(socket net.Conn, cfg *gossh.ServerConfig) {
	defer func() { _ = socket.Close() }()
	if err := socket.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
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

func (p *dnsWirePeer) serveSession(ch gossh.Channel, requests <-chan *gossh.Request) {
	defer func() { _ = ch.Close() }()
	req := <-requests
	if req == nil {
		return
	}
	p.execs.Add(1)
	var exec struct{ Command string }
	if p.rejectExec.Load() || req.Type != "exec" || gossh.Unmarshal(req.Payload, &exec) != nil ||
		exec.Command != "/usr/bin/sudo -n -- /usr/local/sbin/nexus-dns-v1" {
		_ = req.Reply(false, nil)
		return
	}
	if err := req.Reply(true, nil); err != nil {
		return
	}
	frame, err := io.ReadAll(io.LimitReader(ch, 70000)) // EOF is part of the contract.
	if err != nil {
		return
	}
	reply, marker := p.reply(string(frame))
	if marker == "drop" {
		return // No terminal status, although the double retained the admission.
	}
	if _, err := ch.Write(reply); err != nil {
		return
	}
	var status [4]byte
	if marker == "nonzero" {
		binary.BigEndian.PutUint32(status[:], 1)
	}
	_, _ = ch.SendRequest("exit-status", false, status[:])
}

func (p *dnsWirePeer) reply(frame string) ([]byte, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastFrame = frame
	header, candidate, ok := strings.Cut(frame, "\n")
	words := strings.Split(header, " ")
	if !ok || len(header)+1 > 256 || len(words) < 8 || words[0] != "NEXUS-DNS/1" {
		return nil, "nonzero"
	}
	reply := map[string]any{
		"version": 1, "kind": words[1], "request_id": words[2], "incarnation": words[3],
		"operation_id": words[4], "base_token": words[5], "candidate_sha256": words[6], "expected_ipv4": words[7],
	}
	identity := strings.Join(words[3:8], " ")
	mode := ""
	switch words[1] {
	case "submit":
		if len(words) != 9 || words[8] != fmt.Sprint(len(candidate)) || words[6] != fmt.Sprintf("%x", sha256.Sum256([]byte(candidate))) {
			return nil, "nonzero"
		}
		mode = p.admit(reply, words[2], identity+" "+words[8])
	case "receipt":
		if len(words) != 8 || candidate != "" {
			return nil, "nonzero"
		}
		reply["result"] = "receipt_not_observed"
		if strings.HasPrefix(p.intent, identity+" ") {
			reply["result"], reply["state"] = "operation", "verified"
			reply["candidate_revision"], reply["verified_revision"] = "fixture-v1", "fixture-v1"
			reply["observed_at"], reply["reason"] = "2026-01-02T03:04:05Z", nil
		}
	default:
		return nil, "nonzero"
	}
	data, err := json.Marshal(reply)
	if err != nil {
		return nil, "nonzero"
	}
	if mode == "oversized" {
		data = append(data, strings.Repeat(" ", 96<<10)...)
	}
	return data, mode
}

func (p *dnsWirePeer) admit(reply map[string]any, requestID, intent string) string {
	if p.intent != "" && p.intent != intent {
		reply["result"], reply["reason"] = "refused", "id_conflict"
		return ""
	}
	reply["result"], reply["admission"] = "accepted", "replay"
	if p.intent == "" {
		p.intent = intent
		p.admissions++
		reply["admission"] = "new"
	}
	switch requestID[0] {
	case 'd':
		return "drop"
	case 'e':
		reply["request_id"] = strings.Repeat("0", 32)
	case 'f':
		return "nonzero"
	case '9':
		reply["state"] = "verified" // Superseded submit shape must not be accepted.
	case '8':
		return "oversized"
	}
	return ""
}

func (p *dnsWirePeer) observation() (string, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastFrame, p.admissions
}
