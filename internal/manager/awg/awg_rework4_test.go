package awg

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Unlike the round-3 command-only fixture, this models the actual container disk:
// config uploads/copies mutate it, reads return it, and stopped containers reject exec.
type rework4Host struct {
	*mockAWGSSHClient
	status     string
	config     string
	runtime    string
	commands   []string
	readErr    bool
	startErr   bool
	inspectErr bool
	listErr    bool
	listOutput string
	runtimeErr bool
	remnants   string
	// Fresh-provisioning failure injection. Each flag fails one required step
	// after its remote effect: a nonzero exit, or (transportUnknown) a lost
	// reply whose effect may already have applied.
	copyConfigErr    bool
	copyStartErr     bool
	chmodErr         bool
	restartErr       bool
	transportUnknown bool
	// stepStderr replaces the remote stderr of a failed required step, and
	// stepTransportErr replaces the transport error returned for a lost reply.
	// Tests use them to prove remote text never reaches the returned error.
	stepStderr       string
	stepTransportErr error
	// staleRuntime makes the restarted container keep its previous interface
	// configuration, so the readback disagrees with the saved config.
	staleRuntime bool
	// savedConfigOverride replaces what the copy step stores, so the container
	// disk disagrees with the configuration the install intended.
	savedConfigOverride string
	// runtimePendingAttempts makes showconf fail for the first N observations,
	// as while the refreshed entrypoint is still bringing the interface up.
	runtimePendingAttempts int
	showconfCalls          int
	// published models Docker's effective UDP port publication for the container:
	// container-side port -> host-side port. It is the container's deployment, not
	// its saved configuration, so a test can move the saved and live listen port
	// while the binding stays where the container was created with it.
	published map[string]string
	// publishedHostIP is the host address Docker binds the publication to. The
	// panel's own `docker run -p port:port/udp` binds every address, which Docker
	// reports as 0.0.0.0; a test lowers it to model a host whose Docker daemon
	// restricts the default publication address.
	publishedHostIP string
	// publishedHostIPs, when set, replaces publishedHostIP with one binding per
	// address so a test can model a dual-stack publication, which Docker reports
	// as an entry per address family.
	publishedHostIPs []string
	publishedErr     bool
}

func newRework4Host(t *testing.T, status string) *rework4Host {
	t.Helper()
	key, _, err := GenerateWGKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := GenerateWGKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	p, err := GenerateAWGParams("standard", true)
	if err != nil {
		t.Fatal(err)
	}
	conf := RenderServerConfig(key, "192.0.2.1", "24", "51999", "1320", p, []AWGPeer{{PublicKey: pub, PresharedKey: psk, AllowedIPs: "192.0.2.2/32"}})
	conf += "# retained operator comment\n"
	values, _, _ := ParseServerConfig(conf)
	port := values["port"]
	return &rework4Host{
		mockAWGSSHClient: newMockAWGSSHClient(),
		status:           status,
		config:           conf,
		runtime:          conf,
		published:        map[string]string{port: port},
		publishedHostIP:  "0.0.0.0",
	}
}

// awgDockerRunPublishedPort reads the host and container UDP port out of the
// panel's own `docker run ... -p 'host':'container'/udp` command, so a fresh
// installation publishes exactly the port the real command publishes.
func awgDockerRunPublishedPort(cmd string) (host, container string, ok bool) {
	m := regexp.MustCompile(`-p '([0-9]+)':'([0-9]+)'/udp`).FindStringSubmatch(cmd)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// awgPublishedPortKey spells a requested port the way Docker keys its port map:
// as the number the container serves, so a request that spells the port with
// leading zeros publishes the same entry as the engine renders it.
func awgPublishedPortKey(raw string) string {
	if canonical, err := canonicalAWGListenPort(raw); err == nil {
		return canonical
	}
	return raw
}

func (h *rework4Host) requiredStepFailure() (string, string, int, error) {
	if h.transportUnknown {
		if h.stepTransportErr != nil {
			return "", "", 0, h.stepTransportErr
		}
		return "", "", 0, errors.New("ssh: connection lost after dispatch")
	}
	if h.stepStderr != "" {
		return "", h.stepStderr, 1, nil
	}
	return "", "command failed", 1, nil
}

func (h *rework4Host) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	h.commands = append(h.commands, cmd)
	switch {
	case strings.Contains(cmd, "docker cp") && strings.Contains(cmd, "_amnz_awg0.conf"):
		h.config = string(h.files["/tmp/_amnz_awg0.conf"])
		if h.savedConfigOverride != "" {
			h.config = h.savedConfigOverride
		}
		if h.copyConfigErr {
			return h.requiredStepFailure()
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "docker cp") && strings.Contains(cmd, "_amnz_start.sh"):
		if h.copyStartErr {
			return h.requiredStepFailure()
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "chmod +x /opt/amnezia/start.sh"):
		if h.chmodErr {
			return h.requiredStepFailure()
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "docker restart"):
		if !h.staleRuntime {
			h.runtime = h.config
		}
		if h.restartErr {
			return h.requiredStepFailure()
		}
		return "amnezia-awg2", "", 0, nil
	case strings.Contains(cmd, "find /opt/amnezia"):
		return h.remnants, "", 0, nil
	case strings.Contains(cmd, "docker ps -a"):
		if h.listOutput != "" {
			return h.listOutput, "", 0, nil
		}
		if h.listErr {
			return "", "daemon unavailable", 1, nil
		}
		if h.status == "missing" {
			return "", "", 0, nil
		}
		return "amnezia-awg2\n", "", 0, nil
	case strings.Contains(cmd, "docker inspect") && strings.Contains(cmd, "NetworkSettings.Ports"):
		if h.publishedErr {
			return "", "no such object", 1, nil
		}
		bindings := make(map[string][]map[string]string, len(h.published))
		hostIPs := h.publishedHostIPs
		if len(hostIPs) == 0 {
			hostIPs = []string{h.publishedHostIP}
		}
		for containerPort, hostPort := range h.published {
			entries := make([]map[string]string, 0, len(hostIPs))
			for _, hostIP := range hostIPs {
				entries = append(entries, map[string]string{"HostIp": hostIP, "HostPort": hostPort})
			}
			bindings[containerPort+"/udp"] = entries
		}
		raw, err := json.Marshal(bindings)
		if err != nil {
			return "", "marshal failed", 1, nil
		}
		return string(raw), "", 0, nil
	case strings.Contains(cmd, "docker inspect"):
		if h.inspectErr {
			return "running", "", 1, nil
		}
		return h.status, "", 0, nil
	case strings.Contains(cmd, "docker cp") && strings.Contains(cmd, "tar -xOf"):
		if h.readErr {
			return "", "read failed", 1, nil
		}
		return h.config, "", 0, nil
	case strings.HasPrefix(cmd, "docker start"):
		if h.startErr {
			return "", "start failed", 1, nil
		}
		h.status = "running"
		return "amnezia-awg2", "", 0, nil
	case strings.Contains(cmd, "showconf awg0"):
		h.showconfCalls++
		if h.runtimePendingAttempts > 0 {
			h.runtimePendingAttempts--
			return "", "interface not ready", 1, nil
		}
		if h.status != "running" || h.runtimeErr {
			return "", "container stopped", 1, nil
		}
		return h.runtime, "", 0, nil
	case strings.Contains(cmd, "docker run -d"):
		h.status = "running"
		if host, container, ok := awgDockerRunPublishedPort(cmd); ok {
			h.published = map[string]string{awgPublishedPortKey(container): awgPublishedPortKey(host)}
		}
	}
	return h.mockAWGSSHClient.defaultRunSudo(cmd)
}

// awgStoredParameterContainers returns the maps an AWG record carries its
// parameters in — the record itself and whichever nested parameter maps it has.
// A record written by this package carries both; a record that predates them is
// read through its own flat entries, so an assertion about the stored parameters
// must ask the record rather than assume a shape.
func awgStoredParameterContainers(meta map[string]any) []map[string]any {
	containers := []map[string]any{meta}
	for _, key := range []string{"awg_params", "params"} {
		if nested, ok := meta[key].(map[string]any); ok && nested != nil {
			containers = append(containers, nested)
		}
	}
	return containers
}

func TestRework4RetryPreservesInstalledState(t *testing.T) {
	for _, state := range []string{"running", "exited", "created"} {
		t.Run(state, func(t *testing.T) {
			h := newRework4Host(t, state)
			before := h.config
			mgr := NewAWGManager(&testAWGSSHProvider{client: h})
			s := &models.Server{ID: 703, Host: "198.51.100.70", Protocols: map[string]any{"awg": map[string]any{"HeaderProtectionKey": "stale"}, "other": "retained"}}
			opts := map[string]any{"reconcile": true, "port": "51820", "awg_profile": "invalid-on-purpose", "server_private_key": "must-not-be-used"}
			for attempt := 0; attempt < 2; attempt++ {
				if err := mgr.Install(context.Background(), s, opts); err != nil {
					t.Fatalf("retry %d: %v", attempt, err)
				}
				if h.config != before {
					t.Fatal("retry replaced saved config, key, wire parameters or peers")
				}
				pub, err := ExtractServerPublicKey(before)
				if err != nil {
					t.Fatal(err)
				}
				meta := s.Protocols["awg"].(map[string]any)
				if meta["public_key"] != pub || meta["port"] != "51999" {
					t.Fatal("metadata did not use actual saved identity/port")
				}
				parsed, _, _ := ParseServerConfig(before)
				// The preserved path refreshes the record the server already
				// carries instead of rebuilding it from the configuration: the
				// record keeps its own entries and gains the nested parameter
				// container when it did not have one. Every container the
				// record ends up carrying must describe the installation on
				// disk.
				for _, wire := range awgStoredParameterContainers(meta) {
					for k, v := range parsed {
						if _, ok := wire[k]; ok && wire[k] != v {
							t.Errorf("metadata %s differs from disk", k)
						}
					}
				}
				if s.Protocols["other"] != "retained" {
					t.Fatal("unrelated protocol lost")
				}
			}
			if len(h.files) != 5 { // Only the original mock seed files; no provisioning uploads.
				t.Fatalf("retry uploaded files: %v", reflect.ValueOf(h.files).MapKeys())
			}
			joined := strings.Join(h.commands, "\n")
			for _, forbidden := range []string{"docker run -d", "docker build", "docker restart", "_amnz_awg0.conf", "wireguard_server_private_key.key"} {
				if strings.Contains(joined, forbidden) {
					t.Errorf("retry attempted destructive provisioning: %s", forbidden)
				}
			}
		})
	}
}

func TestRework4LegacyAndShowconfSemantics(t *testing.T) {
	h := newRework4Host(t, "running")
	key := interfacePrivateKey(h.config)
	h.config = "[Interface]\nPrivateKey = " + key + "\nListenPort = 51999\nMTU = 1320\nAddress = 192.0.2.1/24\nTable = off\nJc = 3\nS1 = 5\nS2 = 9\nH1 = 10\nH2 = 20\nH3 = 30\nH4 = 40\n"
	// showconf omits awg-quick fields and may clamp the private scalar.
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64
	h.runtime = strings.ReplaceAll(h.config, key, base64.StdEncoding.EncodeToString(raw))
	for _, line := range []string{"MTU = 1320\n", "Address = 192.0.2.1/24\n", "Table = off\n"} {
		h.runtime = strings.ReplaceAll(h.runtime, line, "")
	}
	s := &models.Server{ID: 703, Host: "198.51.100.70", Protocols: map[string]any{"awg": map[string]any{"HeaderProtectionKey": "stale", "S3": "stale"}}}
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	if err := mgr.Install(context.Background(), s, map[string]any{"preserve_identity": true}); err != nil {
		t.Fatal(err)
	}
	meta := s.Protocols["awg"].(map[string]any)
	if _, ok := meta["HeaderProtectionKey"]; ok {
		t.Fatal("stale HP key survived legacy recovery")
	}
	// The saved configuration of this legacy installation carries no S3/S4, so
	// the adoption must not invent one for the record it keeps: those spellings
	// may be absent or empty, never a generated default. (This fixture seeds a
	// record that predates the nested parameter maps, and the preserved path
	// refreshes a record in place instead of rebuilding it from the
	// configuration.)
	for _, wire := range awgStoredParameterContainers(meta) {
		for _, key := range []string{"cookie_reply_packet_junk_size", "transport_packet_junk_size", "underload_packet_junk_size", "S3", "S4"} {
			if got, present := wire[key]; present && got != "" {
				t.Fatalf("legacy absent S3/S4 replaced by a default: %q = %v", key, got)
			}
		}
	}
}

func TestRework4MissingContainerRequiresFreshEvidence(t *testing.T) {
	for _, remnants := range []string{"", "/opt/amnezia/awg/awg0.conf"} {
		t.Run(fmt.Sprintf("remnants=%t", remnants != ""), func(t *testing.T) {
			h := newRework4Host(t, "missing")
			h.remnants = remnants
			mgr := NewAWGManager(&testAWGSSHProvider{client: h})
			s := &models.Server{ID: 703, Host: "198.51.100.70"}
			err := mgr.Install(context.Background(), s, map[string]any{"reconcile": true})
			if remnants != "" {
				if err == nil {
					t.Fatal("orphaned identity overwritten")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if h.status != "running" || h.config == "" {
				t.Fatal("fresh installation did not create/configure container")
			}
		})
	}
}

func TestRework4RetryFailsClosed(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*rework4Host)
	}{
		{"list_error", func(h *rework4Host) { h.listErr = true }},
		{"multiple_containers", func(h *rework4Host) { h.listOutput = "amnezia-awg\namnezia-awg2" }},
		{"invalid_container", func(h *rework4Host) { h.listOutput = "unrelated" }},
		{"runtime_error", func(h *rework4Host) { h.runtimeErr = true }},
		{"runtime_empty", func(h *rework4Host) { h.runtime = "" }},
		{"runtime_peer_loss", func(h *rework4Host) { h.runtime = strings.Split(h.runtime, "[Peer]")[0] }},
		{"runtime_key_change", func(h *rework4Host) {
			key, _, _ := GenerateWGKeypair()
			h.runtime = strings.ReplaceAll(h.runtime, interfacePrivateKey(h.runtime), key)
		}},
		{"runtime_wire_change", func(h *rework4Host) { h.runtime = strings.ReplaceAll(h.runtime, "Jc = ", "Jc = 99") }},
		{"unknown_section", func(h *rework4Host) { h.config += "[Unknown]\n" }},
		{"malformed_directive", func(h *rework4Host) { h.config += "invalid\n" }},
		{"bad_psk", func(h *rework4Host) {
			h.config = strings.ReplaceAll(h.config, "PresharedKey = ", "PresharedKey = invalid")
		}},
		{"inspect_error", func(h *rework4Host) { h.inspectErr = true }},
		{"unknown_state", func(h *rework4Host) { h.status = "restarting" }},
		{"read_error", func(h *rework4Host) { h.readErr = true }},
		{"missing_config", func(h *rework4Host) { h.config = "" }},
		{"malformed_key", func(h *rework4Host) {
			h.config = strings.Replace(h.config, interfacePrivateKey(h.config), "invalid", 1)
		}},
		{"duplicate_key", func(h *rework4Host) {
			h.config = strings.Replace(h.config, "[Interface]", "[Interface]\nPrivateKey = invalid", 1)
		}},
		{"missing_port", func(h *rework4Host) { h.config = strings.ReplaceAll(h.config, "ListenPort = 51999", "") }},
		{"bad_peer", func(h *rework4Host) { h.config += "\n[Peer]\nPublicKey = invalid\n" }},
		{"runtime_drift", func(h *rework4Host) {
			h.runtime = strings.ReplaceAll(h.runtime, "ListenPort = 51999", "ListenPort = 52000")
		}},
		{"start_error", func(h *rework4Host) { h.status = "exited"; h.startErr = true }},
		{"missing_existing_container", func(h *rework4Host) { h.status = "missing" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRework4Host(t, "running")
			tc.mutate(h)
			before := h.config
			mgr := NewAWGManager(&testAWGSSHProvider{client: h})
			s := &models.Server{ID: 703, Host: "198.51.100.70", Protocols: map[string]any{"awg": map[string]any{"public_key": "existing"}}}
			if err := mgr.Install(context.Background(), s, map[string]any{"preserve_containers": true}); err == nil {
				t.Fatal("uncertain retry succeeded")
			}
			if h.config != before {
				t.Fatal("failed retry changed disk")
			}
			if fmt.Sprint(s.Protocols["awg"].(map[string]any)["public_key"]) != "existing" {
				t.Fatal("failed retry committed metadata")
			}
			if _, ok := h.files["/tmp/_amnz_awg0.conf"]; ok {
				t.Fatal("failed retry uploaded replacement")
			}
		})
	}
}
