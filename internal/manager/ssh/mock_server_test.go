package ssh

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

type CommandHandler func(cmd string, stdin []byte) (stdout, stderr string, exitCode int)

// mockStallDuration is how long a stalled peer stays silent. It is far longer
// than any bound a test installs, so a caller that gives up on time is
// distinguishable from one that waited for the peer.
const mockStallDuration = 10 * time.Second

type MockSSHServer struct {
	t            *testing.T
	listener     net.Listener
	hostKey      gossh.Signer
	user         string
	password     string
	authKey      gossh.PublicKey
	baseDir      string
	mu           sync.RWMutex
	handlers     map[string]CommandHandler
	activeConns  map[net.Conn]struct{}
	closed       bool
	hangCommands bool
	// ignoreKeepalives makes the peer accept a keepalive request and never
	// answer it, which models an established session that stopped serving
	// requests while its socket stays open.
	ignoreKeepalives bool
	// hangSFTP accepts the sftp subsystem and never serves it, which models a
	// peer whose file-transfer requests stopped being answered.
	hangSFTP   bool
	channels   atomic.Int64
	commands   atomic.Int64
	keepalives atomic.Int64
	// connects counts accepted TCP connections, so a test can tell a reused
	// transport from a replacement handshake.
	connects atomic.Int64
}

func NewMockSSHServer(t *testing.T, user, password string) *MockSSHServer {
	t.Helper()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate host key: %v", err)
	}

	hostSigner, err := gossh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatalf("failed to create host signer: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on local port: %v", err)
	}

	baseDir := t.TempDir()

	s := &MockSSHServer{
		t:           t,
		listener:    listener,
		hostKey:     hostSigner,
		user:        user,
		password:    password,
		baseDir:     baseDir,
		handlers:    make(map[string]CommandHandler),
		activeConns: make(map[net.Conn]struct{}),
	}

	s.setupDefaultHandlers()
	go s.acceptLoop()

	return s
}

func (s *MockSSHServer) SetAuthorizedKey(pub gossh.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authKey = pub
}

func (s *MockSSHServer) SetCommandHandler(prefix string, h CommandHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[prefix] = h
}

func (s *MockSSHServer) SetHangCommands(hang bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hangCommands = hang
}

func (s *MockSSHServer) SetIgnoreKeepalives(ignore bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ignoreKeepalives = ignore
}

// SetHangSFTP makes the peer accept the sftp subsystem and stop answering the
// requests it receives, so a caller can be shown to give up on its own deadline.
func (s *MockSSHServer) SetHangSFTP(hang bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hangSFTP = hang
}

func (s *MockSSHServer) Addr() string {
	return s.listener.Addr().String()
}

func (s *MockSSHServer) Host() string {
	addr := s.listener.Addr().(*net.TCPAddr)
	return addr.IP.String()
}

func (s *MockSSHServer) Port() int {
	addr := s.listener.Addr().(*net.TCPAddr)
	return addr.Port
}

func (s *MockSSHServer) PublicKey() gossh.PublicKey {
	return s.hostKey.PublicKey()
}

func (s *MockSSHServer) Fingerprint() string {
	return FingerprintSHA256(s.hostKey.PublicKey())
}

func (s *MockSSHServer) BaseDir() string {
	return s.baseDir
}

func (s *MockSSHServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	_ = s.listener.Close()

	for conn := range s.activeConns {
		_ = conn.Close()
	}
	s.mu.Unlock()
}

func (s *MockSSHServer) DisconnectAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn := range s.activeConns {
		_ = conn.Close()
		delete(s.activeConns, conn)
	}
}

func (s *MockSSHServer) setupDefaultHandlers() {
	s.handlers["uname -sr && cat /etc/os-release 2>/dev/null | head -2"] = func(cmd string, stdin []byte) (string, string, int) {
		return "Linux 6.8.0-generic\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"", "", 0
	}

	s.handlers["uname -s && uname -n && uname -r && uname -m"] = func(cmd string, stdin []byte) (string, string, int) {
		return "Linux\ntest-host\n6.8.0-generic\nx86_64", "", 0
	}

	s.handlers[`cat /etc/os-release 2>/dev/null | grep -E '^PRETTY_NAME=' | head -1 | cut -d= -f2- | tr -d '"'`] = func(cmd string, stdin []byte) (string, string, int) {
		return "Ubuntu 24.04 LTS", "", 0
	}

	s.handlers[`cat /proc/uptime 2>/dev/null | awk '{print $1}'`] = func(cmd string, stdin []byte) (string, string, int) {
		return "54321.00", "", 0
	}

	s.handlers["docker info"] = func(cmd string, stdin []byte) (string, string, int) {
		return "Containers: 2\nRunning: 2", "", 0
	}

	s.handlers["command -v apt-get"] = func(cmd string, stdin []byte) (string, string, int) {
		return "/usr/bin/apt-get", "", 0
	}
}

func (s *MockSSHServer) acceptLoop() {
	config := &gossh.ServerConfig{
		PasswordCallback: func(conn gossh.ConnMetadata, pass []byte) (*gossh.Permissions, error) {
			s.mu.RLock()
			expectedUser := s.user
			expectedPass := s.password
			s.mu.RUnlock()

			if conn.User() == expectedUser && string(pass) == expectedPass {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected for %q", conn.User())
		},
		PublicKeyCallback: func(conn gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			s.mu.RLock()
			authKey := s.authKey
			s.mu.RUnlock()

			if authKey != nil && bytes.Equal(key.Marshal(), authKey.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("public key rejected")
		},
		KeyboardInteractiveCallback: func(conn gossh.ConnMetadata, client gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
			s.mu.RLock()
			expectedPass := s.password
			s.mu.RUnlock()

			answers, err := client("", "", []string{"Password:"}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) == 1 && answers[0] == expectedPass {
				return nil, nil
			}
			return nil, fmt.Errorf("keyboard interactive failed")
		},
	}
	config.AddHostKey(s.hostKey)

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.connects.Add(1)

		s.mu.Lock()
		if s.closed {
			_ = conn.Close()
			s.mu.Unlock()
			return
		}
		s.activeConns[conn] = struct{}{}
		s.mu.Unlock()

		go s.handleConn(conn, config)
	}
}

func (s *MockSSHServer) handleConn(netConn net.Conn, config *gossh.ServerConfig) {
	defer func() {
		s.mu.Lock()
		delete(s.activeConns, netConn)
		s.mu.Unlock()
		_ = netConn.Close()
	}()

	sshConn, chans, reqs, err := gossh.NewServerConn(netConn, config)
	if err != nil {
		return
	}
	defer sshConn.Close()

	// Discard or handle global requests
	go func() {
		for req := range reqs {
			if req.Type == "keepalive@openssh.com" {
				s.keepalives.Add(1)
				s.mu.RLock()
				ignore := s.ignoreKeepalives
				s.mu.RUnlock()
				if ignore {
					continue // Received, deliberately not answered.
				}
				_ = req.Reply(true, nil)
			} else {
				_ = req.Reply(false, nil)
			}
		}
	}()

	for newChannel := range chans {
		s.channels.Add(1)
		switch newChannel.ChannelType() {
		case "session":
			channel, requests, err := newChannel.Accept()
			if err != nil {
				continue
			}
			go s.handleSession(channel, requests)
		default:
			_ = newChannel.Reject(gossh.UnknownChannelType, "unsupported channel type")
		}
	}
}

func (s *MockSSHServer) handleSession(ch gossh.Channel, reqs <-chan *gossh.Request) {
	defer ch.Close()

	for req := range reqs {
		switch req.Type {
		case "exec":
			s.commands.Add(1)
			s.mu.RLock()
			hang := s.hangCommands
			s.mu.RUnlock()

			if hang {
				_ = req.Reply(true, nil)
				time.Sleep(10 * time.Second)
				return
			}

			if len(req.Payload) < 4 {
				_ = req.Reply(false, nil)
				return
			}
			cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
			cmd := string(req.Payload[4 : 4+cmdLen])
			_ = req.Reply(true, nil)

			// Read stdin synchronously if command expects stdin (sudo -S or bash script)
			var stdinBytes []byte
			if strings.Contains(cmd, "-S") {
				var lineBuf bytes.Buffer
				b := make([]byte, 1)
				for {
					n, err := ch.Read(b)
					if n > 0 {
						lineBuf.WriteByte(b[0])
						if b[0] == '\n' {
							break
						}
					}
					if err != nil {
						break
					}
				}
				stdinBytes = lineBuf.Bytes()
			} else if strings.Contains(cmd, "bash -s") || strings.Contains(cmd, "/bin/bash -s") {
				var buf bytes.Buffer
				b := make([]byte, 1024)
				for {
					n, err := ch.Read(b)
					if n > 0 {
						buf.Write(b[:n])
					}
					if err != nil {
						break
					}
				}
				stdinBytes = buf.Bytes()
			}

			stdout, stderr, exitCode := s.dispatchCommand(cmd, stdinBytes)

			if stdout != "" {
				_, _ = ch.Write([]byte(stdout + "\n"))
			}
			if stderr != "" {
				_, _ = ch.Stderr().Write([]byte(stderr + "\n"))
			}

			// Send exit status
			statusPayload := make([]byte, 4)
			binary.BigEndian.PutUint32(statusPayload, uint32(exitCode))
			_, _ = ch.SendRequest("exit-status", false, statusPayload)
			return

		case "subsystem":
			if len(req.Payload) < 4 {
				_ = req.Reply(false, nil)
				return
			}
			subLen := binary.BigEndian.Uint32(req.Payload[:4])
			subsystem := string(req.Payload[4 : 4+subLen])

			if subsystem == "sftp" {
				_ = req.Reply(true, nil)
				s.handleSFTP(ch)
				return
			}
			_ = req.Reply(false, nil)

		case "shell":
			_ = req.Reply(true, nil)
			// Read shell script from stdin
			scriptBytes, _ := io.ReadAll(ch)
			stdout, stderr, exitCode := s.dispatchCommand(string(scriptBytes), scriptBytes)
			if stdout != "" {
				_, _ = ch.Write([]byte(stdout + "\n"))
			}
			if stderr != "" {
				_, _ = ch.Stderr().Write([]byte(stderr + "\n"))
			}
			statusPayload := make([]byte, 4)
			binary.BigEndian.PutUint32(statusPayload, uint32(exitCode))
			_, _ = ch.SendRequest("exit-status", false, statusPayload)
			return

		case "pty-req", "env":
			_ = req.Reply(true, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *MockSSHServer) dispatchCommand(cmd string, stdin []byte) (stdout, stderr string, exitCode int) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	trimmed := strings.TrimSpace(cmd)

	// 1. Check exact or prefix handlers
	for pattern, handler := range s.handlers {
		if trimmed == pattern || strings.HasPrefix(trimmed, pattern) {
			return handler(cmd, stdin)
		}
	}

	// 2. Direct echo commands
	if strings.HasPrefix(trimmed, "echo ") && !strings.Contains(trimmed, "| sudo") {
		arg := strings.TrimPrefix(trimmed, "echo ")
		arg = strings.Trim(arg, `"'`)
		return arg, "", 0
	}

	// 3. Sudo commands
	if strings.HasPrefix(trimmed, "sudo ") || strings.Contains(trimmed, "sudo -S") || strings.Contains(trimmed, "sudo -n") {
		// Sudo password validation if non-root
		if strings.Contains(cmd, "-S") {
			pass := strings.TrimSpace(string(stdin))
			if s.password != "" && pass != s.password && !strings.Contains(cmd, s.password) {
				return "", "sudo: 1 incorrect password attempt", 1
			}
		}
		// Echo or simple commands in sudo
		if strings.Contains(cmd, "echo") {
			return "success", "", 0
		}
		if out, errStr, code, handled := s.handleFileCommand(cmd); handled {
			return out, errStr, code
		}
		return "sudo executed", "", 0
	}

	// 4. File commands without sudo (e.g. root)
	if out, errStr, code, handled := s.handleFileCommand(cmd); handled {
		return out, errStr, code
	}

	// 5. Explicit test exit codes
	if strings.Contains(trimmed, "exit 42") {
		return "", "custom error", 42
	}

	if strings.Contains(trimmed, "exit 1") {
		return "", "failure", 1
	}

	// 6. Command existence checks (command -v ...)
	if strings.HasPrefix(trimmed, "command -v") {
		return "", "not found", 1
	}

	// 7. Default fallback
	return "", "", 0
}

func unwrapCommand(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	const bashPrefix = "/bin/bash -c "
	if idx := strings.Index(trimmed, bashPrefix); idx != -1 {
		sub := strings.TrimSpace(trimmed[idx+len(bashPrefix):])
		if strings.HasPrefix(sub, "'") && strings.HasSuffix(sub, "'") && len(sub) >= 2 {
			sub = sub[1 : len(sub)-1]
			sub = strings.ReplaceAll(sub, `'\''`, `'`)
		}
		return strings.TrimSpace(sub)
	}
	if strings.HasPrefix(trimmed, "sudo ") {
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "sudo "))
	}
	return trimmed
}

func splitShellArgs(cmd string) []string {
	var args []string
	var current strings.Builder
	inSingleQuote := false
	inDoubleQuote := false
	escaped := false

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			current.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingleQuote {
			escaped = true
			continue
		}
		if ch == '\'' && !inDoubleQuote {
			inSingleQuote = !inSingleQuote
			continue
		}
		if ch == '"' && !inSingleQuote {
			inDoubleQuote = !inDoubleQuote
			continue
		}
		if (ch == ' ' || ch == '	') && !inSingleQuote && !inDoubleQuote {
			if current.Len() > 0 {
				args = append(args, current.String())
				current.Reset()
			}
			continue
		}
		current.WriteByte(ch)
	}
	if current.Len() > 0 {
		args = append(args, current.String())
	}
	return args
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	info, err := os.Stat(src)
	mode := os.FileMode(0644)
	if err == nil {
		mode = info.Mode()
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		return err
	}
	_ = os.Remove(src)
	return nil
}

func (s *MockSSHServer) resolvePath(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(s.baseDir, p)
}

func (s *MockSSHServer) handleFileCommand(cmd string) (stdout, stderr string, exitCode int, handled bool) {
	unwrapped := unwrapCommand(cmd)
	args := splitShellArgs(unwrapped)
	if len(args) == 0 {
		return "", "", 0, false
	}

	switch args[0] {
	case "test":
		if len(args) == 3 && args[1] == "-f" {
			info, err := os.Stat(s.resolvePath(args[2]))
			if err != nil || !info.Mode().IsRegular() {
				return "", "", 1, true
			}
			return "", "", 0, true
		}
		return "", "test: expected -f path", 2, true

	case "mkdir":
		var paths []string
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if a == ">" || a == ">>" || a == "<" || a == "|" || a == "&&" || a == "||" || a == ";" || strings.HasPrefix(a, "2>") || strings.HasPrefix(a, "1>") {
				break
			}
			paths = append(paths, a)
		}
		for _, p := range paths {
			_ = os.MkdirAll(s.resolvePath(p), 0755)
		}
		return "", "", 0, true

	case "mv":
		var paths []string
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if a == ">" || a == ">>" || a == "<" || a == "|" || a == "&&" || a == "||" || a == ";" || strings.HasPrefix(a, "2>") || strings.HasPrefix(a, "1>") {
				break
			}
			paths = append(paths, a)
		}
		if len(paths) >= 2 {
			src := s.resolvePath(paths[0])
			dst := s.resolvePath(paths[1])
			if st, err := os.Stat(dst); err == nil && st.IsDir() {
				dst = filepath.Join(dst, filepath.Base(src))
			}
			_ = os.MkdirAll(filepath.Dir(dst), 0755)
			if _, err := os.Stat(src); err == nil {
				if err := moveFile(src, dst); err != nil {
					return "", err.Error(), 1, true
				}
			}
			return "", "", 0, true
		}
		return "", "mv: missing operand", 1, true

	case "rm":
		var paths []string
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if a == ">" || a == ">>" || a == "<" || a == "|" || a == "&&" || a == "||" || a == ";" || strings.HasPrefix(a, "2>") || strings.HasPrefix(a, "1>") {
				break
			}
			paths = append(paths, a)
		}
		for _, p := range paths {
			_ = os.RemoveAll(s.resolvePath(p))
		}
		return "", "", 0, true

	case "chmod":
		var nonFlags []string
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if a == ">" || a == ">>" || a == "<" || a == "|" || a == "&&" || a == "||" || a == ";" || strings.HasPrefix(a, "2>") || strings.HasPrefix(a, "1>") {
				break
			}
			nonFlags = append(nonFlags, a)
		}
		if len(nonFlags) >= 2 {
			if perm, err := strconv.ParseUint(nonFlags[0], 8, 32); err == nil {
				for _, p := range nonFlags[1:] {
					_ = os.Chmod(s.resolvePath(p), os.FileMode(perm))
				}
			}
		}
		return "", "", 0, true

	case "cat":
		if len(args) != 2 {
			return "", "cat: missing operand", 1, true
		}
		data, err := os.ReadFile(s.resolvePath(args[1]))
		if err != nil {
			return "", err.Error(), 1, true
		}
		return string(data), "", 0, true

	case "chown":
		return "", "", 0, true

	default:
		return "", "", 0, false
	}
}

func (s *MockSSHServer) handleSFTP(ch gossh.Channel) {
	s.mu.RLock()
	hang := s.hangSFTP
	s.mu.RUnlock()
	if hang {
		// The subsystem request is already accepted; serving nothing is what a
		// peer that stopped answering its file-transfer requests looks like.
		time.Sleep(mockStallDuration)
		return
	}
	// Root the SFTP server to our isolated temp directory
	server, err := sftp.NewServer(ch, sftp.WithDebug(io.Discard))
	if err != nil {
		return
	}
	if err := server.Serve(); err != nil && !errors.Is(err, io.EOF) {
		_ = server.Close()
	}
}

// Helper to write files to mock server filesystem
func (s *MockSSHServer) WriteFile(relPath string, data []byte, perm os.FileMode) error {
	fullPath := filepath.Join(s.baseDir, relPath)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
		return err
	}
	return os.WriteFile(fullPath, data, perm)
}

// Helper to read files from mock server filesystem
func (s *MockSSHServer) ReadFile(relPath string) ([]byte, error) {
	fullPath := filepath.Join(s.baseDir, relPath)
	return os.ReadFile(fullPath)
}
