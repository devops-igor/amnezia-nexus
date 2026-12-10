package awg

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// awgForbiddenRepeatCommands are the commands a repeat install must never issue
// once it has established that an installation already exists: every one of
// them removes, replaces or reinitializes something the running server needs.
var awgForbiddenRepeatCommands = []string{
	"docker stop",
	"docker rm",
	"docker run",
	"docker build",
	"docker pull",
	"docker restart",
	"_amnz_awg0.conf",
	"_amnz_start.sh",
	"wireguard_server_private_key.key",
	"wireguard_psk.key",
}

// newConvergedAWGHost installs once through the real entry point and returns the
// host in exactly the state that install left behind: the container, its saved
// configuration and the running interface. Every repeat test below drives a
// second attempt against that state instead of a fresh fixture.
func newConvergedAWGHost(t *testing.T, params map[string]any) (*rework4Host, *AWGManager, *models.Server, string) {
	t.Helper()
	h := newRework4Host(t, "missing")
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	server := &models.Server{ID: 801, Host: "198.51.100.81", Protocols: map[string]any{"other": "retained"}}
	if err := mgr.Install(context.Background(), server, params); err != nil {
		t.Fatalf("first install failed: %v", err)
	}
	return h, mgr, server, h.config
}

func awgCommandsSince(h *rework4Host, from int) []string {
	return append([]string(nil), h.commands[from:]...)
}

func awgAssertNoForbiddenCommands(t *testing.T, issued []string) {
	t.Helper()
	for _, cmd := range issued {
		for _, forbidden := range awgForbiddenRepeatCommands {
			if strings.Contains(cmd, forbidden) {
				t.Errorf("repeat install issued %q (%s)", cmd, forbidden)
			}
		}
	}
}

func awgAssertCommandIssued(t *testing.T, issued []string, marker string) {
	t.Helper()
	for _, cmd := range issued {
		if strings.Contains(cmd, marker) {
			return
		}
	}
	t.Fatalf("repeat install never issued %q; it did not inspect the host: %v", marker, issued)
}

func awgSnapshotAWGMetadata(t *testing.T, server *models.Server) map[string]any {
	t.Helper()
	raw, err := json.Marshal(server.Protocols["awg"])
	if err != nil {
		t.Fatalf("marshal AWG metadata: %v", err)
	}
	var snapshot map[string]any
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("unmarshal AWG metadata: %v", err)
	}
	return snapshot
}

// A repeat install whose request describes the installation that is already
// running is a no-op: it verifies the saved configuration and the running
// interface, reports success, and touches nothing — no container removal, no
// rebuild, no configuration upload, no new key material and no restart.
func TestAWGConvergedInstallRepeatIsNoOp(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h, mgr, server, installed := newConvergedAWGHost(t, params)
	metadata := awgSnapshotAWGMetadata(t, server)
	files := make(map[string][]byte, len(h.files))
	for path, content := range h.files {
		files[path] = append([]byte(nil), content...)
	}
	before := len(h.commands)

	if err := mgr.Install(context.Background(), server, params); err != nil {
		t.Fatalf("converged repeat reported failure: %v", err)
	}

	if h.config != installed {
		t.Fatal("converged repeat replaced the saved configuration")
	}
	if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
		t.Errorf("converged repeat rewrote the stored metadata:\n got %v\nwant %v", got, metadata)
	}
	if server.Protocols["other"] != "retained" {
		t.Error("converged repeat changed an unrelated protocol record")
	}

	issued := awgCommandsSince(h, before)
	awgAssertNoForbiddenCommands(t, issued)
	awgAssertCommandIssued(t, issued, "docker ps -a")
	awgAssertCommandIssued(t, issued, "tar -xOf")
	awgAssertCommandIssued(t, issued, "showconf awg0")
	if !reflect.DeepEqual(h.files, files) {
		t.Errorf("converged repeat created or changed staged files: %v", reflect.ValueOf(h.files).MapKeys())
	}
}

// The install that produced the installation may have failed after the remote
// work landed, so the panel's metadata can be missing while the server is
// perfectly installed. The repeat derives the record from the verified
// installation instead of replacing the installation.
func TestAWGConvergedInstallRepeatRestoresMissingMetadata(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h, mgr, server, installed := newConvergedAWGHost(t, params)
	server.Protocols = map[string]any{"other": "retained"}
	before := len(h.commands)

	if err := mgr.Install(context.Background(), server, params); err != nil {
		t.Fatalf("repeat with a missing metadata record reported failure: %v", err)
	}

	meta, ok := server.Protocols["awg"].(map[string]any)
	if !ok {
		t.Fatal("repeat did not derive the missing AWG metadata record")
	}
	pub, err := ExtractServerPublicKey(installed)
	if err != nil {
		t.Fatalf("read installed identity: %v", err)
	}
	if meta["public_key"] != pub {
		t.Errorf("derived identity %v does not match the installation %s", meta["public_key"], pub)
	}
	if meta["port"] != "51820" {
		t.Errorf("derived port %v does not match the installation's 51820", meta["port"])
	}
	if h.config != installed {
		t.Fatal("repeat replaced the saved configuration while restoring metadata")
	}
	awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
}

// A stopped installation whose saved configuration already matches the request
// is started and verified: the retry converges on the state an uninterrupted
// install leaves, and it still never rebuilds the container or rotates identity.
func TestAWGConvergedInstallRepeatStartsStoppedInstallation(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h, mgr, server, installed := newConvergedAWGHost(t, params)
	h.status = "exited" // the container is stopped, e.g. after a host reboot
	before := len(h.commands)

	if err := mgr.Install(context.Background(), server, params); err != nil {
		t.Fatalf("repeat against a stopped installation reported failure: %v", err)
	}

	issued := awgCommandsSince(h, before)
	awgAssertNoForbiddenCommands(t, issued)
	starts := 0
	for _, cmd := range issued {
		if strings.HasPrefix(cmd, "docker start") {
			starts++
		}
	}
	if starts != 1 {
		t.Errorf("repeat started the stopped installation %d times, want 1", starts)
	}
	if h.status != "running" {
		t.Errorf("installation left in state %q, want running", h.status)
	}
	if h.config != installed {
		t.Fatal("repeat replaced the saved configuration of a stopped installation")
	}
}

// A request that differs from the installation is refused before anything is
// generated or removed: silently replacing the server would rotate its identity
// and drop every peer. The refusal is typed and names the paths that can change
// an installed server — and only those: the listen port is published by the
// container, so saving the configuration cannot change it and the refusal must
// not offer that route.
func TestAWGInstallRepeatRefusesChangedSettings(t *testing.T) {
	cases := []struct {
		name     string
		change   map[string]any
		want     string
		routes   []string
		noRoutes []string
	}{
		{
			name:     "port",
			change:   map[string]any{"port": "51821", "awg_profile": "standard"},
			want:     "listen port",
			routes:   []string{"Uninstall action"},
			noRoutes: []string{"Config view"},
		},
		{
			name:   "profile_mtu",
			change: map[string]any{"port": "51820", "awg_profile": "pro"},
			want:   "MTU",
			routes: []string{"Config view", "Uninstall action"},
		},
		{
			name:   "profile_parameters",
			change: map[string]any{"port": "51820", "awg_profile": "lite"},
			want:   "obfuscation",
			routes: []string{"Config view", "Uninstall action"},
		},
		{
			name:   "header_protection",
			change: map[string]any{"port": "51820", "awg_profile": "standard", "awg_header_protection": false},
			want:   "header protection",
			routes: []string{"Config view", "Uninstall action"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, mgr, server, installed := newConvergedAWGHost(t, map[string]any{"port": "51820", "awg_profile": "standard"})
			metadata := awgSnapshotAWGMetadata(t, server)
			before := len(h.commands)

			err := mgr.Install(context.Background(), server, tc.change)
			if err == nil {
				t.Fatal("a changed install request replaced the running installation")
			}
			if !errors.Is(err, ErrAWGInstallIntentConflict) {
				t.Fatalf("refusal is not typed as an intent conflict: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("refusal %q does not name %q", err, tc.want)
			}
			for _, route := range tc.routes {
				if !strings.Contains(err.Error(), route) {
					t.Errorf("refusal %q does not name the %q route", err, route)
				}
			}
			for _, route := range tc.noRoutes {
				if strings.Contains(err.Error(), route) {
					t.Errorf("refusal %q offers the %q route, which cannot achieve this change", err, route)
				}
			}
			if h.config != installed {
				t.Fatal("refused request replaced the saved configuration")
			}
			if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
				t.Error("refused request rewrote the stored metadata")
			}
			issued := awgCommandsSince(h, before)
			awgAssertNoForbiddenCommands(t, issued)
			awgAssertCommandIssued(t, issued, "docker ps -a")
		})
	}
}

// A host whose installation cannot be inspected or read is not treated as fresh.
// The repeat reports the unknown state and leaves the installation alone, because
// "could not determine" is not "nothing is installed".
func TestAWGInstallRepeatRefusesUninspectableInstallation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*rework4Host)
		want   string
	}{
		{name: "list_error", mutate: func(h *rework4Host) { h.listErr = true }},
		{name: "inspect_error", mutate: func(h *rework4Host) { h.inspectErr = true }},
		{name: "read_error", mutate: func(h *rework4Host) { h.readErr = true }},
		{name: "ambiguous", mutate: func(h *rework4Host) { h.listOutput = "amnezia-awg\namnezia-awg2" }},
		{name: "unknown_state", mutate: func(h *rework4Host) { h.status = "restarting" }},
		{name: "unreadable_config", mutate: func(h *rework4Host) { h.config = "" }},
		{
			// The record says AWG is installed while the host holds no
			// container: an absent container is not evidence that the identity
			// may be replaced, so the refusal names the path that clears the
			// record instead.
			name:   "container_missing_with_metadata",
			mutate: func(h *rework4Host) { h.status = "missing" },
			want:   "Uninstall action",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, mgr, server, _ := newConvergedAWGHost(t, map[string]any{"port": "51820"})
			metadata := awgSnapshotAWGMetadata(t, server)
			tc.mutate(h)
			observed := h.config
			before := len(h.commands)

			err := mgr.Install(context.Background(), server, map[string]any{"port": "51820"})
			if err == nil {
				t.Fatal("install reported success over an installation it could not read")
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("refusal %q does not name %q", err, tc.want)
			}
			if h.config != observed {
				t.Fatalf("install changed the saved configuration of an unreadable installation: %q", h.config)
			}
			if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
				t.Error("failed repeat rewrote the stored metadata")
			}
			awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
		})
	}
}

// The refusal for a lost or ambiguous installation names the uninstall path, and
// that path really does make a fresh install possible: removing the protocol
// clears the record and the host remnants, after which the same request
// initializes a new installation. This keeps the refusal from being a dead end.
func TestAWGUninstallThenInstallReplacesARefusedInstallation(t *testing.T) {
	h := newRework4Host(t, "missing")
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	server := &models.Server{ID: 803, Host: "198.51.100.83", Protocols: map[string]any{}}

	params := map[string]any{"port": "51820"}
	if err := mgr.Install(context.Background(), server, params); err != nil {
		t.Fatalf("first install failed: %v", err)
	}
	firstIdentity, err := ExtractServerPublicKey(h.config)
	if err != nil {
		t.Fatalf("read first identity: %v", err)
	}

	// The container is gone while the panel still records the installation.
	h.status = "missing"
	if err := mgr.Install(context.Background(), server, params); err == nil {
		t.Fatal("install over a recorded installation with no container was accepted")
	}

	// The uninstall path the refusal names: the manager removes the container
	// and the host directories, and the install handler clears the record.
	if err := mgr.Uninstall(context.Background(), server); err != nil {
		t.Fatalf("uninstall failed: %v", err)
	}
	server.Protocols = map[string]any{}
	h.status = "missing"
	h.config = ""

	if err := mgr.Install(context.Background(), server, params); err != nil {
		t.Fatalf("install after uninstall failed: %v", err)
	}
	secondIdentity, err := ExtractServerPublicKey(h.config)
	if err != nil {
		t.Fatalf("read replacement identity: %v", err)
	}
	if secondIdentity == firstIdentity {
		t.Fatal("replacement installation reused the previous identity")
	}
}

// The copy step's reply can be lost after the configuration landed. The server
// is left intact and the attempt reports failure; the following attempt
// inspects the host, finds saved configuration that matches the request and a
// running interface that does not, and reports that instead of rebuilding the
// installation. Identity material is never regenerated to reach a known state.
func TestAWGInstallLostReplyIsReconciledByInspection(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h := newRework4Host(t, "missing")
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	server := &models.Server{ID: 802, Host: "198.51.100.82", Protocols: map[string]any{}}

	// The configuration copy completes inside the container and its reply is
	// lost, so the first attempt reports an unknown outcome.
	h.copyConfigErr, h.transportUnknown = true, true
	if err := mgr.Install(context.Background(), server, params); err == nil {
		t.Fatal("a lost reply was reported as a successful install")
	}
	leftBehind := h.config
	h.copyConfigErr, h.transportUnknown = false, false
	before := len(h.commands)

	err := mgr.Install(context.Background(), server, params)
	if err == nil {
		t.Fatal("a repeat whose running state is unknown was reported as success")
	}
	for _, want := range []string{"left untouched", "Uninstall action"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("repeat error %q does not report %q", err, want)
		}
	}
	if h.config != leftBehind {
		t.Fatal("repeat replaced the configuration the interrupted attempt left behind")
	}
	issued := awgCommandsSince(h, before)
	awgAssertNoForbiddenCommands(t, issued)
	awgAssertCommandIssued(t, issued, "docker ps -a")
	awgAssertCommandIssued(t, issued, "tar -xOf")
	if _, ok := server.Protocols["awg"]; ok {
		t.Fatal("failed repeat published installed metadata")
	}
}

// A listen port is a number: the saved spelling and the request may differ in
// padding while describing the same port, and that request still describes the
// installation. This keeps the equivalence the saved-versus-running comparison
// already uses from becoming a refusal in the install-intent comparison.
func TestAWGConvergedInstallRepeatAcceptsEquivalentPortSpelling(t *testing.T) {
	h, mgr, server, installed := newConvergedAWGHost(t, map[string]any{"port": "51820"})
	before := len(h.commands)

	if err := mgr.Install(context.Background(), server, map[string]any{"port": "051820"}); err != nil {
		t.Fatalf("repeat with a zero-padded spelling of the installed port was refused: %v", err)
	}
	if h.config != installed {
		t.Fatal("repeat with an equivalent port spelling replaced the installation")
	}
	awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
}

// The intent comparison reads the profile's values through ranges that restate
// GenerateAWGParams' own draws, because a profile name is not persisted in the
// saved configuration. This pins the two together: every value a profile
// generates at either header-protection mode must describe the same profile
// (otherwise a converged repeat would be refused), and a profile's values must
// not satisfy another profile (otherwise a changed profile would silently be
// treated as converged).
func TestAWGInstallProfileRangesMatchGeneratedProfiles(t *testing.T) {
	profiles := []string{"lite", "standard", "pro"}
	const samples = 200
	for _, headerProtection := range []bool{true, false} {
		for _, profile := range profiles {
			for i := 0; i < samples; i++ {
				params, err := GenerateAWGParams(profile, headerProtection)
				if err != nil {
					t.Fatalf("generate %s params: %v", profile, err)
				}
				params.Port = "51820"
				key, _, err := GenerateWGKeypair()
				if err != nil {
					t.Fatalf("generate key: %v", err)
				}
				conf := RenderServerConfig(key, "10.8.1.1", "24", params.Port, params.MTU, params, nil)
				values, _, err := ParseServerConfig(conf)
				if err != nil {
					t.Fatalf("parse generated %s configuration: %v", profile, err)
				}
				existing := &awgExistingInstallation{Values: values, Port: "51820"}
				want := awgInstallIntent{Port: "51820", Profile: profile, HeaderProtection: headerProtection}
				if err := awgIntentMismatch(existing, want); err != nil {
					t.Fatalf("%s sample %d (header protection %t) does not describe its own profile: %v",
						profile, i, headerProtection, err)
				}
				for _, other := range profiles {
					if other == profile {
						continue
					}
					otherWant := awgInstallIntent{Port: "51820", Profile: other, HeaderProtection: headerProtection}
					if err := awgIntentMismatch(existing, otherWant); err == nil {
						t.Fatalf("%s sample %d (header protection %t) was accepted as the %s profile",
							profile, i, headerProtection, other)
					}
				}
			}
		}
	}
}

// awgRecordContainers returns the maps a stored AWG record carries its
// parameters in: the record itself and the nested parameter maps that backend
// attachment and reachability checks read. The test keeps its own copy so the
// assertions describe what consumers read rather than what the producer writes.
func awgRecordContainers(meta map[string]any) map[string]map[string]any {
	containers := map[string]map[string]any{"record": meta}
	for _, key := range []string{"awg_params", "params"} {
		if nested, ok := meta[key].(map[string]any); ok && nested != nil {
			containers[key] = nested
		}
	}
	return containers
}

// The verified remote configuration is the authority for every parameter it
// carries. A repeat install reports the installation as converged, and the
// install handler persists the record it leaves behind while backend attachment
// and reachability checks read that record back, so parameters carried over
// from an earlier installation would be reported and consumed as the
// installation actually being served.
//
// The case is real: the record survives a container rebuild and an operator's
// configuration save, and the wire parameters are regenerated whenever a new
// installation is created. The repeat must therefore replace every parameter
// the saved configuration proves with the value it proves, drop a parameter the
// configuration does not carry at all, and preserve the material the
// configuration cannot carry: the client-only CPS blobs I1-I5 and the
// client-side content padding, which never appear in a server configuration.
func TestAWGConvergedInstallRepeatRefreshesVerifiedParameters(t *testing.T) {
	cases := []struct {
		name string
		// params describe the installation the fixture converges on.
		params map[string]any
		// stale seeds a value under a metadata spelling, together with the key
		// of the parsed saved configuration that spelling must end up equal to.
		stale []struct {
			spelling     string
			verifiedKey  string
			absentRemote bool
		}
		// dropped lists spellings the verified configuration does not carry, so
		// the refreshed record must not keep them at any level.
		dropped []string
	}{
		{
			name:   "header_protection_enabled",
			params: map[string]any{"port": "51820", "awg_profile": "standard"},
			stale: []struct {
				spelling     string
				verifiedKey  string
				absentRemote bool
			}{
				{"mtu", "mtu", false},
				{"Jc", "junk_packet_count", false},
				{"junk_packet_count", "junk_packet_count", false},
				{"S1", "init_packet_junk_size", false},
				{"init_packet_junk_size", "init_packet_junk_size", false},
				{"H1", "init_packet_magic_header", false},
				{"HeaderProtectionKey", "header_protection_key", false},
				{"header_protection_key", "header_protection_key", false},
				{"random_trailers", "random_trailers", false},
			},
		},
		{
			name:   "header_protection_disabled",
			params: map[string]any{"port": "51820", "awg_profile": "standard", "awg_header_protection": false},
			stale: []struct {
				spelling     string
				verifiedKey  string
				absentRemote bool
			}{
				{"HeaderProtectionKey", "", true},
				{"header_protection_key", "", true},
				{"random_trailers", "", true},
			},
			dropped: []string{"HeaderProtectionKey", "header_protection_key", "random_trailers"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, mgr, server, installed := newConvergedAWGHost(t, tc.params)
			verified, _, err := ParseServerConfig(installed)
			if err != nil {
				t.Fatalf("parse the installed configuration: %v", err)
			}

			meta, ok := server.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatal("the first install published no AWG record")
			}
			// Client-only material the panel relies on, captured before the
			// repeat so the refresh cannot silently discard it. Only I1 is
			// populated for a single mimicry protocol; the other slots are
			// still part of the stored record and must survive unchanged.
			clientOnly := make(map[string]string, 8)
			for _, key := range []string{"i1", "i2", "i3", "i4", "i5", "dns1", "subnet_ip", "content_padding_addition"} {
				value, _ := meta[key].(string)
				required := key == "i1" || key == "dns1" || key == "subnet_ip"
				if required && value == "" {
					t.Fatalf("fixture: the published record carries no %s to preserve", key)
				}
				clientOnly[key] = value
			}

			for _, stale := range tc.stale {
				for name, container := range awgRecordContainers(meta) {
					container[stale.spelling] = "stale-" + name
				}
			}
			before := len(h.commands)

			if err := mgr.Install(context.Background(), server, tc.params); err != nil {
				t.Fatalf("converged repeat with a stale record reported failure: %v", err)
			}

			meta, ok = server.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatal("the converged repeat lost the AWG record")
			}
			containers := awgRecordContainers(meta)
			for _, stale := range tc.stale {
				if stale.absentRemote {
					continue
				}
				want := verified[stale.verifiedKey]
				if want == "" {
					t.Fatalf("fixture: the installed configuration carries no %s", stale.verifiedKey)
				}
				for name, container := range containers {
					if got, _ := container[stale.spelling].(string); got != want {
						t.Errorf("%s %q = %q, want the verified value %q", name, stale.spelling, got, want)
					}
				}
			}
			// Every parameter the saved configuration proves, not only the ones
			// seeded stale here, must describe the installation being served.
			// The list is the parameter spelling the record carries: the saved
			// configuration also holds the interface private key and address,
			// which are identity and addressing rather than obfuscation.
			recorded := []string{
				"port", "mtu",
				"junk_packet_count", "junk_packet_min_size", "junk_packet_max_size",
				"init_packet_junk_size", "response_packet_junk_size",
				"cookie_reply_packet_junk_size", "transport_packet_junk_size",
				"init_packet_magic_header", "response_packet_magic_header",
				"underload_packet_magic_header", "transport_packet_magic_header",
				"header_protection_key", "random_trailers", "disable_cookies",
			}
			for _, key := range recorded {
				want, carried := verified[key]
				if !carried {
					continue
				}
				for name, container := range containers {
					if got, _ := container[key].(string); got != want {
						t.Errorf("%s %q = %q, want the verified value %q", name, key, got, want)
					}
				}
			}
			for _, key := range tc.dropped {
				for name, container := range containers {
					if got, present := container[key]; present {
						t.Errorf("%s %q = %v survived although the saved configuration does not carry it", name, key, got)
					}
				}
			}
			// The client-only material cannot come from the saved configuration,
			// so it is the one thing the refresh must not overwrite or drop.
			for _, key := range []string{"i1", "i2", "i3", "i4", "i5", "content_padding_addition", "dns1", "subnet_ip"} {
				if got, _ := meta[key].(string); got != clientOnly[key] {
					t.Errorf("client-only %q = %q, want the preserved %q", key, got, clientOnly[key])
				}
			}
			if h.config != installed {
				t.Fatal("converged repeat replaced the saved configuration while refreshing the record")
			}
			if server.Protocols["other"] != "retained" {
				t.Error("converged repeat changed an unrelated protocol record")
			}
			awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
		})
	}
}
