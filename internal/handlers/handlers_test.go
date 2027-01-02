package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
	"github.com/go-chi/chi/v5"
	gossh "golang.org/x/crypto/ssh"
)

const testSecretKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func setupTestHandlers(t *testing.T) (*Handlers, *database.DB, *config.Config) {
	t.Helper()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "handlers_test.db")
	db, err := database.Open(dbPath, testSecretKey)
	if err != nil {
		t.Fatalf("failed to open test db: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
	})

	cfg := &config.Config{
		AppVersion:  config.AppVersion,
		AppCodename: config.AppCodename,
		Host:        "127.0.0.1",
		Port:        5000,
		SecretKey:   testSecretKey,
	}

	_ = config.LoadTranslations()

	sshPool := ssh.NewSSHClientPool(ssh.PoolConfig{
		IdleTimeout:     5 * time.Minute,
		KeepAlivePeriod: 30 * time.Second,
	}, db)
	// The pool's constructor starts its keep-alive and sweep loops. Registering
	// the release after the database cleanup means the cleanup stack runs pool
	// first, then database: the loops are joined while the store they may touch
	// is still open. Closing it here rather than through Dependencies is
	// deliberate: a test may swap h.sshPool for a mock, and the pool this
	// fixture created still owns those loops either way.
	t.Cleanup(func() { releaseFixtureSSHPool(t, sshPool) })

	vpnSvc, err := vpn.NewVPNService(db, nil)
	if err != nil {
		t.Fatalf("failed to create test VPN service: %v", err)
	}
	// The fixture's own service may carry enabled backends and their
	// return-path readers. Registering its release after the database and SSH
	// cleanups means devices are released first, while the store the
	// administrative disable persists through is still open.
	t.Cleanup(func() { releaseFixtureVPNService(t, vpnSvc) })

	reg := manager.NewRegistry()
	reg.Register(&mockProtocolManager{protocol: "awg"})
	reg.Register(&mockProtocolManager{protocol: "telemt"})

	h := NewHandlers(Dependencies{
		Config:     cfg,
		DB:         db,
		Registry:   reg,
		SSHPool:    sshPool,
		VPNService: vpnSvc,
	})

	return h, db, cfg
}

func setupTestHandlersWithMockSSH(t *testing.T, client *testMockSSHClient) (*Handlers, *database.DB, *config.Config) {
	t.Helper()
	h, db, cfg := setupTestHandlers(t)
	mockPool := &testMockSSHPool{client: client}
	h.sshPool = mockPool
	h.awgMgr = awg.NewAWGManager(mockPool)
	h.mtproxylMgr = mtproxyl.NewMTProxyLManager(mockPool)
	h.registry = manager.NewRegistry()
	h.registry.Register(h.awgMgr)
	h.registry.Register(h.mtproxylMgr)
	if h.vpnSvc != nil {
		h.vpnSvc.SetAWGStatusProvider(h.awgMgr)
	}
	return h, db, cfg
}

type mockProtocolManager struct {
	protocol            string
	installFn           func(ctx context.Context, server *models.Server, params map[string]any) error
	uninstallFn         func(ctx context.Context, server *models.Server) error
	getClientsFn        func(ctx context.Context, server *models.Server) ([]map[string]any, error)
	addClientFn         func(ctx context.Context, server *models.Server, clientParams map[string]any) (map[string]any, error)
	removeClientFn      func(ctx context.Context, server *models.Server, clientID string) error
	rollbackAddClientFn func(ctx context.Context, server *models.Server, addResult map[string]any) error
	getClientConfigFn   func(ctx context.Context, server *models.Server, clientID string) (string, error)
}

func (m *mockProtocolManager) Protocol() string {
	return m.protocol
}

func (m *mockProtocolManager) Install(ctx context.Context, server *models.Server, params map[string]any) error {
	if m.installFn != nil {
		return m.installFn(ctx, server, params)
	}
	return nil
}

func (m *mockProtocolManager) Uninstall(ctx context.Context, server *models.Server) error {
	if m.uninstallFn != nil {
		return m.uninstallFn(ctx, server)
	}
	return nil
}

func (m *mockProtocolManager) GetClients(ctx context.Context, server *models.Server) ([]map[string]any, error) {
	if m.getClientsFn != nil {
		return m.getClientsFn(ctx, server)
	}
	return []map[string]any{
		{
			"clientId":   "client-1",
			"client_id":  "client-1",
			"clientName": "Test Client",
			"userData":   map[string]any{"clientName": "Test Client"},
		},
	}, nil
}

func (m *mockProtocolManager) AddClient(ctx context.Context, server *models.Server, clientParams map[string]any) (map[string]any, error) {
	if m.addClientFn != nil {
		return m.addClientFn(ctx, server, clientParams)
	}
	id := fmt.Sprintf("new-client-%d", defaultClientSeq.Add(1))
	return map[string]any{
		"clientId":  id,
		"client_id": id,
		"config":    "[Interface]\nPrivateKey=testkey\nAddress=10.0.0.5/32\n",
	}, nil
}

// defaultClientSeq keeps default mock credentials unique, as real managers issue them.
var defaultClientSeq atomic.Int64

func (m *mockProtocolManager) RemoveClient(ctx context.Context, server *models.Server, clientID string) error {
	if m.removeClientFn != nil {
		return m.removeClientFn(ctx, server, clientID)
	}
	return nil
}

func (m *mockProtocolManager) RollbackAddClient(ctx context.Context, server *models.Server, addResult map[string]any) error {
	if m.rollbackAddClientFn != nil {
		return m.rollbackAddClientFn(ctx, server, addResult)
	}
	clientID, _ := addResult["client_id"].(string)
	if clientID == "" {
		clientID, _ = addResult["clientId"].(string)
	}
	return m.RemoveClient(ctx, server, clientID)
}

func (m *mockProtocolManager) GetClientConfig(ctx context.Context, server *models.Server, clientID string) (string, error) {
	if m.getClientConfigFn != nil {
		return m.getClientConfigFn(ctx, server, clientID)
	}
	return "[Interface]\nPrivateKey=testkey\nAddress=10.0.0.5/32\n", nil
}

type testMockSSHClient struct {
	serverID          *int64
	cmdFunc           func(ctx context.Context, cmd string) (string, string, int, error)
	sudoCmdFunc       func(ctx context.Context, cmd string) (string, string, int, error)
	commandMu         sync.Mutex
	runCommands       []string
	sudoCommands      []string
	downloadFn        func(ctx context.Context, path string) ([]byte, error)
	uploadFn          func(ctx context.Context, path string, content []byte) error
	fileExistsFn      func(ctx context.Context, path string) (bool, error)
	uploadSudoMode    os.FileMode
	uploadedFiles     map[string][]byte
	startedContainers map[string]bool
}

// awgPublishedPortMap renders the port map Docker reports for the AWG container
// the panel creates: the listen port the installed configuration names,
// published on every IPv4 address. A configuration that names no port publishes
// nothing, which is how an installation whose deployment cannot be read looks
// from here.
func awgPublishedPortMap(conf []byte) string {
	for _, line := range strings.Split(string(conf), "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "ListenPort = ")
		port := strings.TrimSpace(value)
		if !ok || port == "" {
			continue
		}
		return fmt.Sprintf(`{"%s/udp":[{"HostIp":"0.0.0.0","HostPort":"%s"}]}`, port, port)
	}
	return "{}"
}

// RunCommand executes on the unprivileged login-shell lane and records the
// command there, so a fixture can tell which lane production actually chose.
func (m *testMockSSHClient) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	m.recordCommand(false, cmd)
	return m.executeCommand(ctx, cmd)
}

// recordCommand keeps the two lanes apart. A test that only sets cmdFunc still
// serves both lanes through executeCommand, but any fixture that sets
// sudoCmdFunc gets a strict split and can assert the actual selection.
func (m *testMockSSHClient) recordCommand(sudo bool, cmd string) {
	m.commandMu.Lock()
	defer m.commandMu.Unlock()
	if sudo {
		m.sudoCommands = append(m.sudoCommands, cmd)
		return
	}
	m.runCommands = append(m.runCommands, cmd)
}

func (m *testMockSSHClient) clearRecordedCommands() {
	m.commandMu.Lock()
	defer m.commandMu.Unlock()
	m.runCommands = nil
	m.sudoCommands = nil
}

func (m *testMockSSHClient) recordedCommands() (run, sudo []string) {
	m.commandMu.Lock()
	defer m.commandMu.Unlock()
	return append([]string(nil), m.runCommands...), append([]string(nil), m.sudoCommands...)
}

func (m *testMockSSHClient) executeCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if m.cmdFunc != nil {
		out, errOut, code, err := m.cmdFunc(ctx, cmd)
		if strings.Contains(cmd, "docker inspect") && out == "" && errOut == "" && code == 0 && err == nil {
			cName := ""
			if strings.Contains(cmd, "xray") {
				cName = "xray"
			} else if strings.Contains(cmd, "caddy") {
				cName = "caddy"
			} else if strings.Contains(cmd, "amnezia") {
				cName = "amnezia"
			}
			if cName != "" && (m.startedContainers == nil || !m.startedContainers[cName]) {
				return "", "Error: No such container: " + cName, 1, nil
			}
			return "true false 123\n", "", 0, nil
		}
		if isXrayLaunchInspect(cmd) && err == nil && code == 0 && !strings.HasPrefix(strings.TrimSpace(out), "{") {
			// Existing fixtures answer the generic docker inspect question with
			// a state string; the launch-input probe confirms the managed
			// launch unless the fixture models absence or returns a descriptor.
			return xrayLaunchInspectJSON(), "", 0, nil
		}
		if strings.Contains(cmd, "docker run") {
			if m.startedContainers == nil {
				m.startedContainers = make(map[string]bool)
			}
			if strings.Contains(cmd, "xray") {
				m.startedContainers["xray"] = true
			}
			if strings.Contains(cmd, "caddy") {
				m.startedContainers["caddy"] = true
			}
			if strings.Contains(cmd, "amnezia") {
				m.startedContainers["amnezia"] = true
			}
		}
		return out, errOut, code, err
	}
	if readCmd, path, ok := remoteFileRead(cmd); ok {
		return m.answerFileRead(readCmd, path)
	}
	if strings.Contains(cmd, "docker inspect") && strings.Contains(cmd, "NetworkSettings.Ports") {
		// Model Docker's publication of the panel's own `docker run -p
		// port:port/udp`: the host port of the same number forwards to the
		// container port on every IPv4 address. The container port is the one
		// the installed configuration names, so this fixture answers for
		// whatever port the install under test requested.
		return awgPublishedPortMap(m.uploadedFiles["/opt/amnezia/awg/awg0.conf"]), "", 0, nil
	}
	if isXrayLaunchInspect(cmd) {
		return xrayLaunchInspectJSON(), "", 0, nil
	}
	if strings.Contains(cmd, "docker inspect") {
		return "true false 123\n", "", 0, nil
	}
	if strings.Contains(cmd, "clientsTable") {
		return `[{"clientId":"client-1","client_id":"client-1","userData":{"clientName":"Test Client","clientPrivateKey":"c29tZXByaXZhdGVrZXk="},"config":"[Interface]\nAddress = 10.8.0.2/24\n"}]`, "", 0, nil
	}
	if strings.Contains(cmd, "docker --version") {
		return "Docker version 24.0.5, build cedb786", "", 0, nil
	}
	if out, errOut, code, err, handled := m.handleAWGProvisioning(cmd); handled {
		return out, errOut, code, err
	}
	if strings.Contains(cmd, "top -bn1") || strings.Contains(cmd, "===CPU===") {
		return "===CPU===\n5.0\n===RAM===\n1048576 2097152\n===DISK===\n1073741824 2147483648\n===NET===\n1000 2000\n===UPTIME===\nup 10 days\n", "", 0, nil
	}
	if strings.Contains(cmd, "tc qdisc") {
		return "qdisc tbf 1: dev eth0 root", "", 0, nil
	}
	if strings.Contains(cmd, "ss -lun") {
		// Preflight: no UDP listener on the requested port.
		return "", "", 0, nil
	}
	if strings.Contains(cmd, "docker ps") {
		// Preflight: publish filter finds no existing binding.
		return "", "", 0, nil
	}
	if out, errOut, code, err, handled := m.answerXrayConfigDirListing(cmd); handled {
		return out, errOut, code, err
	}
	if strings.HasPrefix(cmd, "for p in ") {
		// Installation state probe: the generic fixture models a node whose
		// launcher and persisted telemt state are already present, so an
		// install takes the existing-launcher path.
		lines := []string{
			mtproxyl.DefaultCLIPath + "=present",
			"/opt/mtproxyl/mtproxyl.sh=present",
			mtproxyl.DefaultSettingsPath + "=present",
			mtproxyl.DefaultSecretsPath + "=present",
		}
		return strings.Join(lines, "\n") + "\n", "", 0, nil
	}
	if cmd == mtproxyl.DefaultCLIPath+" status --json" {
		return `{"status":"running","port":443,"domain":"example.invalid"}`, "", 0, nil
	}
	return "ok", "", 0, nil
}

// isXrayLaunchInspect reports whether cmd is the manager's incumbent container
// launch-input probe. Fixtures that answer generic docker inspect questions with
// a placeholder must answer this probe with a real launch descriptor.
func isXrayLaunchInspect(cmd string) bool {
	return strings.Contains(cmd, "docker inspect") && strings.Contains(cmd, "json .Config")
}

// xrayLaunchInspectJSON renders the recognized managed launch descriptor: the
// pinned binary, one explicit config file and read-only mounts of the managed
// config directory at both engine paths.
func xrayLaunchInspectJSON() string {
	config := fmt.Sprintf(`{"Image":%q,"Entrypoint":["/usr/bin/xray"],"Cmd":["-config","/etc/xray/config.json"],"Env":[]}`, xray.XrayLegacyImage)
	mounts := fmt.Sprintf(`[{"Type":"tmpfs","Source":"","Destination":"/tmp","RW":true},{"Type":"tmpfs","Source":"","Destination":"/run","RW":true},{"Type":"bind","Source":%q,"Destination":"/etc/xray","RW":false},{"Type":"bind","Source":%q,"Destination":"/usr/local/etc/xray","RW":false}]`,
		xray.XrayConfigDir, xray.XrayConfigDir)
	return config + "\n" + mounts
}

// isXrayConfigDirListing reports whether cmd is the manager's config-directory
// listing. A real host answers it with the directory's entry names, one per
// line; an SSH double that lets the command fall through to its generic reply
// makes the fixture look like a host holding a config input named "ok", which
// admission refuses.
func isXrayConfigDirListing(cmd string) bool {
	return strings.Contains(cmd, "ls -A ") && strings.Contains(cmd, xray.XrayConfigDir)
}

// xrayConfigDirListingAnswer renders `ls -A` output for a host directory
// holding the given entries.
func xrayConfigDirListingAnswer(entries ...string) string {
	if len(entries) == 0 {
		return ""
	}
	return strings.Join(entries, "\n") + "\n"
}

// xrayConfigDirNames returns the direct entry names the xray config directory
// holds in a fixture's host file map.
func xrayConfigDirNames(files map[string][]byte) []string {
	prefix := xray.XrayConfigDir + "/"
	var names []string
	for path := range files {
		rest, ok := strings.CutPrefix(path, prefix)
		if !ok || rest == "" || strings.Contains(rest, "/") {
			continue
		}
		names = append(names, rest)
	}
	sort.Strings(names)
	return names
}

// answerXrayConfigDirListing answers the config-directory listing from the
// fixture's uploaded host contents: the files it uploaded under the xray
// config directory are the directory's entries.
func (m *testMockSSHClient) answerXrayConfigDirListing(cmd string) (string, string, int, error, bool) {
	if !isXrayConfigDirListing(cmd) {
		return "", "", 0, nil, false
	}
	return xrayConfigDirListingAnswer(xrayConfigDirNames(m.uploadedFiles)...), "", 0, nil, true
}

// remoteFileRead reports whether cmd is one of the two remote file reads the
// panel issues, and returns its verb and target path. Only the reads the config
// editor performs are modelled here; every other command keeps its own fixture.
func remoteFileRead(cmd string) (verb, path string, ok bool) {
	for _, candidate := range []string{"base64", "cat"} {
		rest, found := strings.CutPrefix(strings.TrimSpace(cmd), candidate+" ")
		if !found {
			continue
		}
		// The plain read discards stderr inline, so its target is the argument
		// that precedes the redirection.
		if arg, _, redirected := strings.Cut(rest, " 2>"); redirected {
			rest = arg
		}
		return candidate, strings.Trim(strings.TrimSpace(rest), `'"`), true
	}
	return "", "", false
}

// answerFileRead answers a remote file read from the fixture's own host contents,
// which are the bytes an upload stored. A plain `cat` reply is trimmed exactly as
// the shared command runner trims every reply it returns: modelling that trim
// keeps the fixture on the real wire shape, so a read path that loses the file's
// trailing bytes fails here instead of passing on an unrealistically faithful
// mock.
func (m *testMockSSHClient) answerFileRead(verb, path string) (string, string, int, error) {
	content, stored := m.uploadedFiles[path]
	if !stored {
		return "", path + ": No such file or directory", 1, nil
	}
	if verb == "base64" {
		// A transport encoding: the shared runner's trim cannot alter it, which
		// is why the exact read carries the document this way.
		return base64.StdEncoding.EncodeToString(content), "", 0, nil
	}
	return strings.TrimSpace(string(content)), "", 0, nil
}

// handleAWGProvisioning models the AWG container disk and running interface for
// fixtures that install through the real manager: the configuration copy stores
// the uploaded bytes, and both the saved and live readbacks return what that
// copy actually applied. It reports whether cmd was one of those steps.
func (m *testMockSSHClient) handleAWGProvisioning(cmd string) (string, string, int, error, bool) {
	if strings.Contains(cmd, "docker ps -a --filter name=amnezia-awg ") {
		// The install asks for the list of every AWG container before it
		// provisions. These fixtures model a host that holds none, so the list
		// is empty instead of the generic placeholder a real docker never
		// returns for a name list.
		return "", "", 0, nil, true
	}
	if strings.Contains(cmd, "find /opt/amnezia") {
		// No identity artifacts survive from an earlier installation.
		return "", "", 0, nil, true
	}
	if strings.Contains(cmd, "docker cp") && strings.Contains(cmd, "_amnz_awg0.conf") {
		if content, ok := m.uploadedFiles["/tmp/_amnz_awg0.conf"]; ok {
			m.uploadedFiles["/opt/amnezia/awg/awg0.conf"] = content
		}
		return "ok", "", 0, nil, true
	}
	if strings.Contains(cmd, "tar -xOf") {
		if content, ok := m.uploadedFiles["/opt/amnezia/awg/awg0.conf"]; ok {
			return string(content), "", 0, nil, true
		}
		return "", "configuration unavailable", 1, nil, true
	}
	if strings.Contains(cmd, "showconf awg0") {
		// The running interface is read back for peer convergence. These
		// fixtures model a host whose only configuration source is the
		// upload below, so an absent upload is an interface holding no
		// peers rather than an unreadable one.
		if content, ok := m.uploadedFiles["/opt/amnezia/awg/awg0.conf"]; ok {
			return string(content), "", 0, nil, true
		}
		return "", "", 0, nil, true
	}
	return "", "", 0, nil, false
}

func (m *testMockSSHClient) RunScript(ctx context.Context, script string) (string, string, int, error) {
	return m.RunCommand(ctx, script)
}

func (m *testMockSSHClient) RunSudoScript(ctx context.Context, script string) (string, string, int, error) {
	return m.RunCommand(ctx, script)
}

func (m *testMockSSHClient) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	m.recordCommand(true, cmd)
	if m.sudoCmdFunc != nil {
		return m.sudoCmdFunc(ctx, cmd)
	}
	return m.executeCommand(ctx, cmd)
}

func (m *testMockSSHClient) UploadFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode) error {
	if m.uploadedFiles == nil {
		m.uploadedFiles = make(map[string][]byte)
	}
	m.uploadedFiles[remotePath] = content
	if m.uploadFn != nil {
		return m.uploadFn(ctx, remotePath, content)
	}
	return nil
}

func (m *testMockSSHClient) UploadSudoFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode) error {
	m.uploadSudoMode = mode
	if m.uploadedFiles == nil {
		m.uploadedFiles = make(map[string][]byte)
	}
	m.uploadedFiles[remotePath] = content
	if m.uploadFn != nil {
		return m.uploadFn(ctx, remotePath, content)
	}
	return nil
}

func (m *testMockSSHClient) DownloadFile(ctx context.Context, remotePath string) ([]byte, error) {
	if m.downloadFn != nil {
		return m.downloadFn(ctx, remotePath)
	}
	if m.uploadedFiles != nil {
		if content, ok := m.uploadedFiles[remotePath]; ok {
			return content, nil
		}
	}
	if strings.Contains(remotePath, "clientsTable") {
		return []byte(`[{"clientId":"client-1","client_id":"client-1","userData":{"clientName":"Test Client"},"config":"[Interface]\nAddress = 10.8.0.2/24\n"}]`), nil
	}
	if strings.Contains(remotePath, "xray/config.json") {
		return []byte("{}"), nil
	}
	if strings.Contains(remotePath, "caddy/Caddyfile") {
		return []byte(":443 {\n}\n"), nil
	}
	return []byte("[Interface]\nAddress = 10.8.0.1/24\nPrivateKey = privkey\n"), nil
}

func (m *testMockSSHClient) DownloadSudoFile(ctx context.Context, remotePath string) ([]byte, error) {
	return m.DownloadFile(ctx, remotePath)
}

func (m *testMockSSHClient) FileExists(ctx context.Context, remotePath string) (bool, error) {
	if m.fileExistsFn != nil {
		return m.fileExistsFn(ctx, remotePath)
	}
	return true, nil
}

func (m *testMockSSHClient) TestConnection(ctx context.Context) (string, error) {
	return "fingerprint:12345", nil
}

func (m *testMockSSHClient) Close() error {
	return nil
}

func (m *testMockSSHClient) IsAlive() bool {
	return true
}

func (m *testMockSSHClient) GetUnderlyingClient() *gossh.Client {
	return nil
}

func (m *testMockSSHClient) GetHost() string {
	return "127.0.0.1"
}

func (m *testMockSSHClient) GetPort() int {
	return 22
}

func (m *testMockSSHClient) GetUser() string {
	return "root"
}

func (m *testMockSSHClient) GetServerID() *int64 {
	return m.serverID
}

func (m *testMockSSHClient) GetLastActive() time.Time {
	return time.Now()
}

func (m *testMockSSHClient) InUse() bool {
	return false
}

type testMockSSHPool struct {
	client     *testMockSSHClient
	err        error
	checkouts  atomic.Int64
	removedMu  sync.Mutex
	removedIDs []int64
}

func (p *testMockSSHPool) Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	p.checkouts.Add(1)
	if p.err != nil {
		return nil, p.err
	}
	return p.client, nil
}

// Checkouts reports how many times Get was called, so a test can assert that a
// refused request never checked out a transport.
func (p *testMockSSHPool) Checkouts() int64 {
	return p.checkouts.Load()
}

func (p *testMockSSHPool) Remove(serverID int64) {
	p.removedMu.Lock()
	defer p.removedMu.Unlock()
	p.removedIDs = append(p.removedIDs, serverID)
}

func (p *testMockSSHPool) RemovedIDs() []int64 {
	p.removedMu.Lock()
	defer p.removedMu.Unlock()
	copied := make([]int64, len(p.removedIDs))
	copy(copied, p.removedIDs)
	return copied
}

func setupFullServerRouter(h *Handlers) *chi.Mux {
	r := chi.NewRouter()
	r.Post("/api/servers/add", h.AddServerHandler)
	r.Post("/api/servers/confirm-fingerprint", h.ConfirmFingerprintHandler)
	r.Post("/api/servers/{server_id}/rename", h.RenameServerHandler)
	r.Patch("/api/servers/{server_id}/rename", h.RenameServerHandler)
	r.Post("/api/servers/{server_id}/host", h.UpdateServerHostHandler)
	r.Patch("/api/servers/{server_id}/host", h.UpdateServerHostHandler)
	r.Post("/api/servers/{server_id}/delete", h.DeleteServerHandler)
	r.Post("/api/servers/{server_id}/reboot", h.RebootServerHandler)
	r.Post("/api/servers/{server_id}/clear", h.ClearServerHandler)
	r.Post("/api/servers/{server_id}/stats", h.ServerStatsHandler)
	r.Post("/api/servers/{server_id}/check", h.ServerCheckHandler)
	r.Post("/api/servers/{server_id}/install", h.InstallProtocolHandler)
	r.Post("/api/servers/{server_id}/uninstall", h.UninstallProtocolHandler)
	r.Post("/api/servers/{server_id}/container/toggle", h.ToggleContainerHandler)
	r.Post("/api/servers/{server_id}/server_config", h.GetServerConfigHandler)
	r.Post("/api/servers/{server_id}/server_config/save", h.SaveServerConfigHandler)
	r.Get("/api/servers/{server_id}/reachability", h.GetServerReachabilityHandler)
	return r
}

func setupFullServerConnectionsRouter(h *Handlers) *chi.Mux {
	r := chi.NewRouter()
	r.Get("/api/servers/{server_id}/connections", h.GetServerConnectionsHandler)
	r.Post("/api/servers/{server_id}/connections/add", h.AddServerConnectionHandler)
	r.Post("/api/servers/{server_id}/connections/{client_id}/rotate-mimicry", h.RotateMimicryHandler)
	r.Post("/api/servers/{server_id}/connections/auto-trial", h.AutoTrialHandler)
	r.Post("/api/servers/{server_id}/connections/remove", h.RemoveServerConnectionHandler)
	r.Post("/api/servers/{server_id}/connections/edit", h.EditServerConnectionHandler)
	r.Post("/api/servers/{server_id}/connections/config", h.GetServerConnectionConfigHandler)
	r.Post("/api/servers/{server_id}/connections/toggle", h.ToggleServerConnectionHandler)
	r.Get("/api/servers/{server_id}/{protocol}/clients", h.GetProtocolClientsHandler)
	return r
}

func setupFullUsersRouter(h *Handlers) *chi.Mux {
	r := chi.NewRouter()
	r.Get("/api/users", h.ListUsersHandler)
	r.Post("/api/users/add", h.AddUserHandler)
	r.Post("/api/users/{user_id}/update", h.UpdateUserHandler)
	r.Post("/api/users/{user_id}/delete", h.DeleteUserHandler)
	r.Post("/api/users/{user_id}/toggle", h.ToggleUserHandler)
	r.Post("/api/users/{user_id}/connections/add", h.AddUserConnectionHandler)
	r.Get("/api/users/{user_id}/connections", h.GetUserConnectionsHandler)
	r.Post("/api/users/{user_id}/share/setup", h.SetupUserShareHandler)
	return r
}

func setupFullConnectionsRouter(h *Handlers) *chi.Mux {
	r := chi.NewRouter()
	r.Get("/api/connections", h.UserGetMyConnectionsHandler)
	r.Post("/api/connections/add", h.UserAddConnectionHandler)
	r.Post("/api/connections/{connection_id}/config", h.UserGetConnectionConfigHandler)
	r.Post("/api/connections/{connection_id}/rename", h.UserRenameConnectionHandler)
	r.Post("/api/connections/{connection_id}/delete", h.UserDeleteConnectionHandler)
	return r
}

func setupFullSettingsRouter(h *Handlers) *chi.Mux {
	r := chi.NewRouter()
	r.Get("/api/settings", h.GetSettingsHandler)
	r.Post("/api/settings/save", h.SaveSettingsHandler)
	r.Get("/api/settings/backup/download", h.DownloadBackupHandler)
	r.Post("/api/settings/backup/restore", h.RestoreBackupHandler)
	return r
}

func setupFullShareRouter(h *Handlers) *chi.Mux {
	r := chi.NewRouter()
	r.Get("/share/{token}", h.SharePageHandler)
	r.Post("/api/share/{token}/auth", h.ShareAuthHandler)
	r.Get("/api/share/{token}/connections", h.GetShareConnectionsHandler)
	r.Post("/api/share/{token}/config/{connection_id}", h.GetShareConnectionConfigHandler)
	return r
}

func setupFullVPNRouter(h *Handlers) *chi.Mux {
	r := chi.NewRouter()
	r.Get("/api/vpn/status", h.VPNStatusHandler)
	r.Get("/api/vpn/sessions", h.VPNSessionsHandler)
	r.Get("/api/vpn/backends", h.VPNBackendsHandler)
	r.Post("/api/vpn/backends/{server_id}/enable", h.VPNEnableBackendHandler)
	r.Post("/api/vpn/backends/{server_id}/disable", h.VPNDisableBackendHandler)
	r.Delete("/api/vpn/backends/{server_id}", h.VPNDeleteBackendHandler)
	r.Get("/api/vpn/tunnels", h.VPNTunnelsHandler)
	r.Get("/api/vpn/config", h.VPNGetConfigHandler)
	r.Post("/api/vpn/config", h.VPNUpdateConfigHandler)
	r.Put("/api/vpn/config", h.VPNUpdateConfigHandler)
	r.Get("/api/vpn/my-connection", h.VPNMyConnectionHandler)
	r.Get("/api/vpn/my-config", h.VPNMyConfigHandler)
	r.Post("/api/vpn/disconnect", h.VPNDisconnectHandler)
	return r
}

func TestHandlersHelpers(t *testing.T) {
	h, db, _ := setupTestHandlers(t)

	// JSON / JSONOK
	w := httptest.NewRecorder()
	h.JSONOK(w, map[string]any{"custom": "value"})
	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"status":"ok"`) || !strings.Contains(w.Body.String(), `"custom":"value"`) {
		t.Errorf("unexpected body: %s", w.Body.String())
	}

	// JSONError
	wErr := httptest.NewRecorder()
	h.JSONError(wErr, http.StatusBadRequest, "err_code", "detail message")
	if wErr.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", wErr.Code)
	}

	// JSONErrorWithFlag
	wFlag := httptest.NewRecorder()
	h.JSONErrorWithFlag(wFlag, http.StatusForbidden, "pwd_req", "Change pwd", true)
	if wFlag.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", wFlag.Code)
	}

	// DecodeJSON empty
	reqEmpty := httptest.NewRequest(http.MethodPost, "/", nil)
	reqEmpty.Body = nil
	if err := h.DecodeJSON(reqEmpty, &map[string]any{}); err == nil {
		t.Errorf("expected error for empty body")
	}

	// DecodeJSON valid
	jsonBody := bytes.NewReader([]byte(`{"foo":"bar"}`))
	reqValid := httptest.NewRequest(http.MethodPost, "/", jsonBody)
	var decoded map[string]string
	if err := h.DecodeJSON(reqValid, &decoded); err != nil || decoded["foo"] != "bar" {
		t.Errorf("DecodeJSON failed: %v", err)
	}

	// GetLang
	reqLang := httptest.NewRequest(http.MethodGet, "/", nil)
	if lang := h.GetLang(reqLang); lang != "en" {
		t.Errorf("expected default en, got %s", lang)
	}
	reqLang.AddCookie(&http.Cookie{Name: "lang", Value: "ru"})
	if lang := h.GetLang(reqLang); lang != "ru" {
		t.Errorf("expected ru, got %s", lang)
	}

	// Translate
	_ = config.LoadTranslations()
	tr := h.Translate(reqLang, "app_title")
	if tr == "" {
		t.Errorf("expected non-empty translation")
	}

	// GenerateVPNLink
	vpnLink := GenerateVPNLink("[Interface]\nPrivateKey=abc\n")
	if !strings.HasPrefix(vpnLink, "vpn://") {
		t.Errorf("expected vpn:// prefix, got %s", vpnLink)
	}

	t.Run("NewHandlers Auto Registration", func(t *testing.T) {
		// Exercised via setupTestHandlersWithMockSSH: nil registry with managers set
		mockPool := &testMockSSHPool{client: &testMockSSHClient{}}
		hAuto := NewHandlers(Dependencies{
			Config:          h.cfg,
			DB:              db,
			SSHPool:         mockPool,
			AWGManager:      awg.NewAWGManager(mockPool),
			MTProxyLManager: mtproxyl.NewMTProxyLManager(mockPool),
		})
		if hAuto.registry == nil {
			t.Fatalf("expected registry to be auto-created")
		}
		for _, p := range []string{"awg", "telemt"} {
			if _, err := hAuto.GetProtocolManager(p); err != nil {
				t.Errorf("expected manager registered for %s, got err: %v", p, err)
			}
		}
		// The DNS protocol is retired: no dependency wires a manager for it, so
		// the resolver must refuse it rather than hand back a DNS manager.
		if mgr, err := hAuto.GetProtocolManager("dns"); err == nil || mgr != nil {
			t.Errorf("expected dns to have no manager, got mgr=%v err=%v", mgr, err)
		}

		// NewHandlers with nothing set
		hEmpty := NewHandlers(Dependencies{})
		if hEmpty.registry == nil {
			t.Errorf("expected empty registry created")
		}
	})

	t.Run("GetProtocolManager", func(t *testing.T) {
		if mgr, err := h.GetProtocolManager("awg"); err != nil || mgr == nil {
			t.Errorf("expected awg manager, got err: %v", err)
		}
		if mgr, err := h.GetProtocolManager("telemt"); err != nil || mgr == nil {
			t.Errorf("expected telemt manager, got err: %v", err)
		}
		if mgr, err := h.GetProtocolManager("dns"); err == nil || mgr != nil {
			t.Errorf("expected dns to be refused, got mgr=%v err=%v", mgr, err)
		}
		if _, err := h.GetProtocolManager("unknown_proto"); err == nil {
			t.Errorf("expected error for unknown protocol")
		}
	})

	// GetLang with panel_lang
	reqPanelLang := httptest.NewRequest(http.MethodGet, "/", nil)
	reqPanelLang.AddCookie(&http.Cookie{Name: "panel_lang", Value: "ru"})
	if lang := h.GetLang(reqPanelLang); lang != "ru" {
		t.Errorf("expected ru from panel_lang, got %s", lang)
	}

	// GetProtocolManager without registry
	hNoReg := &Handlers{
		awgMgr:      awg.NewAWGManager(nil),
		mtproxylMgr: mtproxyl.NewMTProxyLManager(nil),
	}
	if _, err := hNoReg.GetProtocolManager("awg"); err != nil {
		t.Errorf("expected awg without registry, got err: %v", err)
	}
	if _, err := hNoReg.GetProtocolManager("telemt"); err != nil {
		t.Errorf("expected telemt without registry, got err: %v", err)
	}
	if _, err := hNoReg.GetProtocolManager("dns"); err == nil {
		t.Errorf("expected dns to be refused without registry")
	}

	// GetSSHClient with nil sshPool or nil server
	hNoPool := &Handlers{}
	if _, err := hNoPool.GetSSHClient(context.Background(), &models.Server{}); err == nil {
		t.Errorf("expected error when sshPool is nil")
	}
	if _, err := h.GetSSHClient(context.Background(), nil); err == nil {
		t.Errorf("expected error when server is nil")
	}

	// isProtocolInstalled tests
	if isProtocolInstalled(nil, "awg") {
		t.Errorf("expected false for nil server")
	}
	if isProtocolInstalled(&models.Server{}, "awg") {
		t.Errorf("expected false for server with nil protocols")
	}
	sInst := &models.Server{
		Protocols: map[string]any{
			"awg": map[string]any{"installed": true},
			"dns": map[string]any{"installed": false},
		},
	}
	if !isProtocolInstalled(sInst, "awg") {
		t.Errorf("expected true for installed awg")
	}
	if !isProtocolInstalled(sInst, "awg2") {
		t.Errorf("expected true for normalized awg2")
	}
	if isProtocolInstalled(sInst, "dns") {
		t.Errorf("expected false for uninstalled dns")
	}
	if isProtocolInstalled(sInst, "telemt") {
		t.Errorf("expected false for missing telemt")
	}

	// serverReachabilityInfo tests
	sIDTest, _ := db.CreateServer(context.Background(), &models.Server{Name: "Reach-Test", Host: "1.2.3.4", SSHUser: "root"})
	_ = db.UpdateServerReachability(context.Background(), sIDTest, models.ReachabilityOnline)
	if st, reach := h.serverReachabilityInfo(context.Background(), sIDTest); st != "online" || !reach {
		t.Errorf("expected online/true, got %s/%v", st, reach)
	}
	_ = db.UpdateServerReachability(context.Background(), sIDTest, models.ReachabilityOffline)
	if st, reach := h.serverReachabilityInfo(context.Background(), sIDTest); st != "offline" || reach {
		t.Errorf("expected offline/false, got %s/%v", st, reach)
	}
	_ = db.UpdateServerReachability(context.Background(), sIDTest, models.ReachabilityUnknown)
	if st, reach := h.serverReachabilityInfo(context.Background(), sIDTest); st != "unknown" || reach {
		t.Errorf("expected unknown/false, got %s/%v", st, reach)
	}

	// effectiveRateLimit and effectiveMaxConnectionsPerUser tests
	if cnt, win := effectiveRateLimit(nil, 5, 60); cnt != 5 || win != 60 {
		t.Errorf("expected default 5/60, got %d/%d", cnt, win)
	}
	uLimits := &models.User{
		Limits: map[string]any{
			"connection_rate_limit_count":  float64(20),
			"connection_rate_limit_window": float64(120),
			"max_connections_per_user":     float64(50),
		},
	}
	if cnt, win := effectiveRateLimit(uLimits, 5, 60); cnt != 20 || win != 120 {
		t.Errorf("expected custom 20/120, got %d/%d", cnt, win)
	}
	if maxC := effectiveMaxConnectionsPerUser(nil, 10); maxC != 10 {
		t.Errorf("expected default 10, got %d", maxC)
	}
	if maxC := effectiveMaxConnectionsPerUser(uLimits, 10); maxC != 50 {
		t.Errorf("expected custom 50, got %d", maxC)
	}
}
