package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/dns"
	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// rawConfigHost models the parts of a host a raw configuration save touches:
// the file itself, the Docker copy a DNS container reads, the container's own
// checker and the MTProxyL CLI. Commands are matched by prefix because the
// handler builds them with escaped arguments.
type rawConfigHost struct {
	client *testMockSSHClient

	files map[string][]byte
	// events records the remote operations in order, so a test can prove the
	// lock is held before the first write.
	events []string

	uploads  int
	restarts int
	reloads  int

	checkAccepts bool
	restartAfter int
	running      bool
	superexpert  bool
	lockFailure  bool
	failRestarts int
	failApplies  int
	reanimator   bool
	runtimePort  int
	// engineConfig is the generated engine configuration the CLI prints for
	// `mtproxyl config`: the renderer's output, composed from the applied
	// settings and then overwritten last by the declared expert overrides. It is
	// the file the engine is started with, so it is what a save must prove.
	engineConfig string
	// expertPort models an expert override on the listener: when set, the final
	// render carries this port while the settings file and the CLI's status port
	// keep reporting the requested one.
	expertPort int
	// explicitListeners models a render that names its listeners in
	// [[server.listeners]] blocks instead of the legacy [server] fields.
	explicitListeners bool
}

// mode is the MTProxyL operating mode the CLI reports.
func (h *rawConfigHost) mode() string {
	if h.reanimator {
		return "reanimator"
	}
	return "manager"
}

const rawConfigTestDNSContainerKey = "/opt/unbound/etc/unbound/unbound.conf"

func newRawConfigHost() *rawConfigHost {
	host := &rawConfigHost{
		client:       &testMockSSHClient{},
		files:        make(map[string][]byte),
		checkAccepts: true,
		running:      true,
	}
	host.client.fileExistsFn = func(_ context.Context, path string) (bool, error) {
		_, ok := host.files[path]
		return ok, nil
	}
	host.client.downloadFn = func(_ context.Context, path string) ([]byte, error) {
		content, ok := host.files[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return append([]byte(nil), content...), nil
	}
	host.client.uploadFn = func(_ context.Context, path string, content []byte) error {
		host.uploads++
		host.events = append(host.events, "upload")
		host.files[path] = append([]byte(nil), content...)
		return nil
	}
	host.client.cmdFunc = host.run
	return host
}

func (h *rawConfigHost) run(_ context.Context, cmd string) (string, string, int, error) {
	fields := strings.Fields(cmd)
	switch {
	case strings.Contains(cmd, "flock_path="):
		h.events = append(h.events, "lock")
		if h.lockFailure {
			return "", "lock unavailable", 2, nil
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "cp -p "):
		content, ok := h.files[rawConfigTestUnquote(fields[2])]
		if !ok {
			return "", "no such predecessor", 1, nil
		}
		dest := rawConfigTestUnquote(fields[3])
		h.files[dest] = append([]byte(nil), content...)
		if len(fields) == 8 && fields[5] == "mv" {
			h.files[rawConfigTestUnquote(fields[7])] = h.files[dest]
			delete(h.files, dest)
		}
		return "", "", 0, nil
	case len(fields) >= 2 && fields[0] == "docker" && fields[1] == "cp":
		h.events = append(h.events, "cp")
		if len(fields) != 4 {
			return "", "unsupported docker cp", 1, nil
		}
		content, ok := h.files[rawConfigTestUnquote(fields[2])]
		if !ok {
			return "", "no such file or directory", 1, nil
		}
		h.files[rawConfigTestUnquote(fields[3])] = append([]byte(nil), content...)
		return "", "", 0, nil
	case strings.Contains(cmd, "docker exec") && strings.Contains(cmd, "unbound-checkconf"):
		h.events = append(h.events, "checkconf")
		if !h.checkAccepts {
			return "", "unbound-checkconf: error", 1, nil
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "cat ") || strings.HasPrefix(cmd, "base64 ") ||
		(strings.HasPrefix(cmd, "docker exec ") && len(fields) >= 5 && (fields[3] == "cat" || fields[3] == "base64")):
		command, path := fields[0], fields[1]
		if fields[0] == "docker" {
			command, path = fields[3], fields[4]
		}
		content, ok := h.files[rawConfigTestUnquote(path)]
		if !ok {
			return "", "no such file", 1, nil
		}
		if command == "base64" {
			return base64.StdEncoding.EncodeToString(content), "", 0, nil
		}
		return strings.TrimSpace(string(content)), "", 0, nil // real RunSession formatting
	case strings.Contains(cmd, "docker exec") && strings.Contains(cmd, "rm -f"):
		h.events = append(h.events, "rm")
		delete(h.files, rawConfigTestUnquote(fields[len(fields)-1]))
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "docker restart"):
		h.events = append(h.events, "restart")
		h.restarts++
		if h.restarts <= h.failRestarts {
			return "", "restart failed", 1, nil
		}
		h.running = h.restarts > h.restartAfter
		return dns.DNSContainerName, "", 0, nil
	case strings.HasPrefix(cmd, "docker inspect"):
		if h.running {
			return "true false 4242\n", "", 0, nil
		}
		return "false false 0\n", "", 0, nil
	case strings.Contains(cmd, "mtproxyl superexpert status"):
		state := map[string]bool{"enabled": h.superexpert, "active": h.superexpert}
		encoded, _ := json.Marshal(state)
		return string(encoded), "", 0, nil
	case strings.Contains(cmd, "mtproxyl mode --json"):
		return fmt.Sprintf(`{"mode":%q}`, h.mode()), "", 0, nil
	case strings.Contains(cmd, "mtproxyl restart"):
		h.events = append(h.events, "apply")
		h.reloads++
		if h.reloads <= h.failApplies {
			return "", "regeneration failed", 1, nil
		}
		h.runtimePort = 443
		port := 443
		manual := h.superexpert
		settings := make(map[string]string)
		for line := range strings.SplitAfterSeq(string(h.files[mtproxyl.DefaultSettingsPath]), "\n") {
			if !strings.HasSuffix(line, "\n") {
				continue
			}
			key, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
			value = strings.Trim(value, "'\"")
			settings[key] = value
			switch key {
			case "PROXY_PORT":
				port = 443
				if n, err := strconv.Atoi(value); err == nil && n > 0 && n <= 65535 {
					port = n
				}
			case "MTPROXYL_MODE":
				h.reanimator = value == "reanimator"
			case "SUPEREXPERT_ENABLED":
				manual = value == "true"
			}
		}
		if !h.reanimator && !manual {
			h.runtimePort = port
		}
		// The renderer composes the engine configuration from the settings and
		// applies the declared expert override last, which is exactly how a
		// listener can end up somewhere other than the settings port.
		h.engineConfig = rawConfigFixtureEngineConfig(settings, port, h.expertPort, h.explicitListeners)
		return "Конфиг обновлён", "", 0, nil
	case strings.Contains(cmd, "mtproxyl config"):
		return h.engineConfig, "", 0, nil
	case strings.Contains(cmd, "mtproxyl status"):
		status := "stopped"
		if h.running {
			status = "running"
		}
		return fmt.Sprintf(`{"status":%q,"mode":%q,"port":%d}`, status, h.mode(), h.runtimePort), "", 0, nil
	case strings.HasPrefix(cmd, "rm -f"):
		h.events = append(h.events, "rm")
		for _, path := range fields[2:] {
			delete(h.files, rawConfigTestUnquote(path))
		}
		return "", "", 0, nil
	}
	return "", "", 0, nil
}

// rawConfigFixtureEngineConfig renders the engine configuration the upstream
// generator writes, in the shape `mtproxyl config` prints: the settings-derived
// values with the expert override applied last. The normalisations below are the
// retained upstream reader's own rules (`PROXY_PROTOCOL` and the boolean
// switches read only the literal `true`), which is what lets a test drive a
// candidate whose text and effect differ.
func rawConfigFixtureEngineConfig(settings map[string]string, port, expertPort int, explicitListeners bool) string {
	boolean := func(key string, fallback bool) string {
		value, present := settings[key]
		if !present {
			if fallback {
				return "true"
			}
			return "false"
		}
		if value == "true" {
			return "true"
		}
		return "false"
	}
	value := func(key, fallback string) string {
		if setting, present := settings[key]; present && setting != "" {
			return setting
		}
		return fallback
	}
	listener := port
	if expertPort != 0 {
		listener = expertPort
	}
	var b strings.Builder
	b.WriteString("  # MTProxyL — конфигурация telemt\n")
	b.WriteString("  [server]\n")
	if !explicitListeners {
		fmt.Fprintf(&b, "  port = %d\n", listener)
	}
	fmt.Fprintf(&b, "  listen_addr_ipv4 = \"0.0.0.0\"\n  proxy_protocol = %s\n", boolean("PROXY_PROTOCOL", false))
	fmt.Fprintf(&b, "  metrics_listen = \"127.0.0.1:%s\"\n", value("PROXY_METRICS_PORT", "9090"))
	if explicitListeners {
		b.WriteString("  [[server.listeners]]\n  ip = \"0.0.0.0\"\n")
		fmt.Fprintf(&b, "  port = %d\n  transport = \"mtproxy\"\n", listener)
	}
	b.WriteString("  [server.api]\n")
	fmt.Fprintf(&b, "  listen = \"127.0.0.1:%s\"\n", value("PROXY_API_PORT", "9091"))
	b.WriteString("  [censorship]\n")
	fmt.Fprintf(&b, "  tls_domain = \"%s\"\n", value("PROXY_DOMAIN", "cloudflare.com"))
	fmt.Fprintf(&b, "  mask = %s\n", boolean("MASKING_ENABLED", true))
	fmt.Fprintf(&b, "  mask_port = %s\n", value("MASKING_PORT", "443"))
	return b.String()
}

// rawConfigTestUnquote strips the shell quoting ssh.EscapeShellArg adds and the
// container prefix docker cp uses, so the fixture can key files by their real
// path inside the host or the container.
func rawConfigTestUnquote(token string) string {
	return strings.TrimPrefix(strings.Trim(token, "'"), dns.DNSContainerName+":")
}

func (h *rawConfigHost) hasEvent(event string) bool {
	for _, got := range h.events {
		if got == event {
			return true
		}
	}
	return false
}

func (h *rawConfigHost) firstEvent() string {
	if len(h.events) == 0 {
		return ""
	}
	return h.events[0]
}

func setupRawConfigSaveTest(t *testing.T, host *rawConfigHost, protocol string) (http.Handler, int64) {
	t.Helper()
	h, db, _ := setupTestHandlersWithMockSSH(t, host.client)
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "raw-config-" + protocol,
		Host:      "192.0.2.80",
		SSHUser:   "root",
		Protocols: map[string]any{protocol: map[string]any{"installed": true}},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	return setupFullServerRouter(h), serverID
}

func dnsConfigPath(t *testing.T) string {
	t.Helper()
	path, ok := models.ConfigPathForProtocol("dns")
	if !ok {
		t.Fatal("dns has no configuration path")
	}
	return path
}

func TestRawConfigSaveRejectsDNSConfigTheServiceCannotParse(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	host.files[path] = []byte(applied)
	host.files[rawConfigTestDNSContainerKey] = []byte(applied)
	host.checkAccepts = false
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", "server:\n  interface: not-a-valid-value\n")

	assertServerConfigResponse(t, w, http.StatusBadRequest, "validation_failed")
	if got := string(host.files[path]); got != applied {
		t.Fatalf("saved configuration changed despite a rejected apply: %q", got)
	}
	if got := string(host.files[rawConfigTestDNSContainerKey]); got != applied {
		t.Fatalf("container configuration changed despite a rejected apply: %q", got)
	}
	if host.restarts != 0 {
		t.Fatalf("rejected configuration restarted the DNS container %d time(s)", host.restarts)
	}
	if !host.hasEvent("checkconf") {
		t.Fatal("the container's own unbound-checkconf was not run against the candidate")
	}
}

func TestRawConfigSaveAppliesAndVerifiesDNS(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	updated := applied + "  do-ip6: no\n"
	host.files[path] = []byte(applied)
	host.files[rawConfigTestDNSContainerKey] = []byte(applied)
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", updated)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if got := string(host.files[path]); got != updated {
		t.Fatalf("saved configuration = %q, want %q", got, updated)
	}
	if got := string(host.files[rawConfigTestDNSContainerKey]); got != updated {
		t.Fatalf("container configuration = %q, want %q", got, updated)
	}
	if host.restarts != 1 {
		t.Fatalf("DNS restarts = %d, want 1", host.restarts)
	}
	if host.firstEvent() != "lock" {
		t.Fatalf("first remote operation = %q, want the remote lock", host.firstEvent())
	}
}

func TestRawConfigSaveRestoresDNSWhenReloadIsUnhealthy(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	updated := applied + "  do-ip6: no\n"
	host.files[path] = []byte(applied)
	host.files[rawConfigTestDNSContainerKey] = []byte(applied)
	// The container started with the new file is unhealthy; the rollback
	// restart is healthy, so the operator learns the apply failed and the
	// previous configuration is serving again.
	host.restartAfter = 1
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", updated)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "verify_failed")
	if got := string(host.files[path]); got != applied {
		t.Fatalf("saved configuration after restore = %q, want %q", got, applied)
	}
	if got := string(host.files[rawConfigTestDNSContainerKey]); got != applied {
		t.Fatalf("container configuration after restore = %q, want %q", got, applied)
	}
	if !host.running {
		t.Fatal("the DNS container was left unhealthy after the restore")
	}
}

// recordRawConfigApplied seeds the record a completed, verified save leaves, so
// a fixture can start from a host whose configuration is known to be applied.
func recordRawConfigApplied(host *rawConfigHost, path, text string) {
	sum := sha256.Sum256([]byte(text))
	host.files[path+".nexus-applied"] = []byte(hex.EncodeToString(sum[:]) + "\n")
}

func TestRawConfigSaveRepeatIsNoOp(t *testing.T) {
	for _, tc := range []struct {
		protocol, path, original, updated string
	}{
		{"dns", "/opt/amnezia/dns/unbound.conf", "server:\n  interface: 0.0.0.0@53\n", "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"},
		{"telemt", mtproxyl.DefaultSettingsPath, "PROXY_PORT='443'\n", "PROXY_PORT='8443'\n"},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			host := newRawConfigHost()
			host.files[tc.path] = []byte(tc.original)
			host.files[rawConfigTestDNSContainerKey] = []byte(tc.original)
			router, serverID := setupRawConfigSaveTest(t, host, tc.protocol)

			first := performServerConfigSave(t, router, serverID, tc.protocol, tc.updated)
			assertServerConfigResponse(t, first, http.StatusOK, "")
			uploads, restarts, reloads := host.uploads, host.restarts, host.reloads

			repeat := performServerConfigSave(t, router, serverID, tc.protocol, tc.updated)

			assertServerConfigResponse(t, repeat, http.StatusOK, "")
			if host.uploads != uploads || host.restarts != restarts || host.reloads != reloads {
				t.Fatalf("repeat changed the host: uploads %d->%d restarts %d->%d reloads %d->%d",
					uploads, host.uploads, restarts, host.restarts, reloads, host.reloads)
			}
		})
	}
}

func TestRawConfigSaveAppliesMatchingFileWithoutAppliedRecord(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	// An earlier panel stored this file without applying it, so the running
	// engine may still use the previous settings; a matching file is not proof.
	const stored = "PROXY_PORT='8443'\n"
	host.files[path] = []byte(stored)
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", stored)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if host.reloads != 1 {
		t.Fatalf("MTProxyL restarts = %d, want 1 for a stored file nothing verified", host.reloads)
	}
}

func TestRawConfigSaveRetriesAfterUnrecoverableFailure(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	const previous = "PROXY_PORT='443'\n"
	const requested = "PROXY_PORT='8443'\n"
	host.files[path] = []byte(previous)
	recordRawConfigApplied(host, path, previous)
	host.client.uploadFn = func(_ context.Context, remotePath string, content []byte) error {
		host.uploads++
		if remotePath == path && string(content) == previous {
			// The restore write is lost, so the requested text stays on disk
			// although the engine never applied it.
			return errors.New("restore write lost")
		}
		host.files[remotePath] = append([]byte(nil), content...)
		return nil
	}
	host.failApplies = 1
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	failed := performServerConfigSave(t, router, serverID, "telemt", requested)
	assertServerConfigResponse(t, failed, http.StatusInternalServerError, "save_failed")
	if got := string(host.files[path]); got != requested {
		t.Fatalf("fixture precondition: settings after the lost restore = %q, want the requested text", got)
	}
	reloads := host.reloads

	retry := performServerConfigSave(t, router, serverID, "telemt", requested)

	assertServerConfigResponse(t, retry, http.StatusOK, "")
	if host.reloads != reloads+1 {
		t.Fatalf("retry after a failed apply restarted %d time(s), want 1", host.reloads-reloads)
	}
}

func TestRawConfigSaveRepeatSkipsReloadWhenApplied(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	host.files[path] = []byte(applied)
	host.files[rawConfigTestDNSContainerKey] = []byte(applied)
	recordRawConfigApplied(host, path, applied)
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", applied)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if host.uploads != 0 {
		t.Fatalf("repeated save wrote %d file(s); the applied text must be a no-op", host.uploads)
	}
	if host.restarts != 0 {
		t.Fatalf("repeated save restarted the DNS container %d time(s)", host.restarts)
	}
}

func TestRawConfigSaveReappliesDNSWhenContainerLagsTheSavedFile(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	host.files[path] = []byte(applied)
	recordRawConfigApplied(host, path, applied)
	// A container recreated from its image runs the image default until the
	// saved file is copied in again, so the saved file alone is not proof.
	host.files[rawConfigTestDNSContainerKey] = []byte("server:\n  interface: 0.0.0.0@53\n  verbosity: 1\n")
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", applied)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if got := string(host.files[rawConfigTestDNSContainerKey]); got != applied {
		t.Fatalf("container configuration = %q, want %q", got, applied)
	}
	if host.restarts != 1 {
		t.Fatalf("DNS restarts = %d, want 1 for a container out of sync", host.restarts)
	}
}

func TestRawConfigSaveTelemtRejectsUnreadableSettings(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	const applied = "PROXY_PORT='443'\n"
	host.files[path] = []byte(applied)
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "not a settings file")

	assertServerConfigResponse(t, w, http.StatusBadRequest, "validation_failed")
	if got := string(host.files[path]); got != applied {
		t.Fatalf("settings file changed despite a rejected save: %q", got)
	}
	if host.reloads != 0 {
		t.Fatalf("rejected settings triggered %d reload(s)", host.reloads)
	}
}

func TestRawConfigSaveTelemtAppliesAndVerifies(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	host.files[path] = []byte("PROXY_PORT='443'\n")
	updated := "PROXY_PORT='8443'\n# operator note\nPROXY_DOMAIN='example.invalid'\n"
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", updated)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if got := string(host.files[path]); got != updated {
		t.Fatalf("settings file = %q, want %q", got, updated)
	}
	if host.reloads != 1 {
		t.Fatalf("MTProxyL regeneration steps = %d, want 1", host.reloads)
	}
	if host.firstEvent() != "lock" {
		t.Fatalf("first remote operation = %q, want the remote lock", host.firstEvent())
	}
}

func TestRawConfigSaveTelemtRefusesManualEngineConfig(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	const applied = "PROXY_PORT='443'\n"
	host.files[path] = []byte(applied)
	host.superexpert = true
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")

	assertServerConfigResponse(t, w, http.StatusConflict, "apply_refused")
	if got := string(host.files[path]); got != applied {
		t.Fatalf("settings file changed despite the refusal: %q", got)
	}
}

func TestRawConfigSaveTelemtRefusesReanimatorTarget(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	const applied = "PROXY_PORT='443'\n"
	host.files[path] = []byte(applied)
	host.reanimator = true
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")

	assertServerConfigResponse(t, w, http.StatusConflict, "apply_refused")
	if got := string(host.files[path]); got != applied {
		t.Fatalf("settings file changed despite the refusal: %q", got)
	}
	if host.reloads != 0 {
		t.Fatalf("a refused save restarted the proxy %d time(s)", host.reloads)
	}
}

func TestRawConfigSaveDNSReloadFailureRestoresPrevious(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	updated := applied + "  do-ip6: no\n"
	host.files[path] = []byte(applied)
	host.files[rawConfigTestDNSContainerKey] = []byte(applied)
	host.failRestarts = 1
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", updated)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "reload_failed")
	if got := string(host.files[path]); got != applied {
		t.Fatalf("saved configuration after restore = %q, want %q", got, applied)
	}
	if got := string(host.files[rawConfigTestDNSContainerKey]); got != applied {
		t.Fatalf("container configuration after restore = %q, want %q", got, applied)
	}
	if !host.running || host.restarts < 2 {
		t.Fatalf("DNS container was not restored and restarted (running=%v restarts=%d)", host.running, host.restarts)
	}
}

func TestRawConfigSaveDNSUnreadableAppliedStateIsRefused(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	host.files[path] = []byte(applied)
	recordRawConfigApplied(host, path, applied)
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", applied)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "read_failed")
	if host.restarts != 0 {
		t.Fatalf("unreadable applied state restarted the container %d time(s)", host.restarts)
	}
}

func TestRawConfigSaveTelemtReloadFailureRestoresPrevious(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	const applied = "PROXY_PORT='443'\n"
	host.files[path] = []byte(applied)
	host.failApplies = 1
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "reload_failed")
	if got := string(host.files[path]); got != applied {
		t.Fatalf("settings after restore = %q, want %q", got, applied)
	}
	if host.reloads != 2 {
		t.Fatalf("MTProxyL regeneration steps = %d, want failed apply plus recovery", host.reloads)
	}
}

func TestRawConfigSaveTelemtRollbackFailureIsReported(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	const applied = "PROXY_PORT='443'\n"
	host.files[path] = []byte(applied)
	host.failApplies = 99
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "save_failed")
	if got := string(host.files[path]); got != applied {
		t.Fatalf("settings after a failed restore = %q, want %q", got, applied)
	}
}

func TestRawConfigSaveTelemtRollbackRemovesFileThatDidNotExist(t *testing.T) {
	host := newRawConfigHost()
	host.failApplies = 99
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "save_failed")
	if _, ok := host.files[mtproxyl.DefaultSettingsPath]; ok {
		t.Fatal("a file that did not exist before the save was left behind")
	}
}

func TestRawConfigSaveLockRefusalIsReported(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	host.files[path] = []byte("server:\n  interface: 0.0.0.0@53\n")
	host.lockFailure = true
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n")

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "save_failed")
	if host.uploads != 0 || host.restarts != 0 {
		t.Fatalf("a refused lock still changed the host: uploads=%d restarts=%d", host.uploads, host.restarts)
	}
}

func TestRawConfigSaveReadFailureIsRefused(t *testing.T) {
	host := newRawConfigHost()
	host.client.fileExistsFn = func(context.Context, string) (bool, error) {
		return false, errors.New("sftp unavailable")
	}
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "read_failed")
	if host.uploads != 0 {
		t.Fatalf("a failed read still wrote %d file(s)", host.uploads)
	}
}
