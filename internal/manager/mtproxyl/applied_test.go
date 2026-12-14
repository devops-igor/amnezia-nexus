package mtproxyl

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// appliedSSHFixture answers the verification reads and records the commands in
// order, so a test can assert the check does not retry. cgroups maps a socket
// pid to the cgroup lines a managed host would expose for it.
type appliedSSHFixture struct {
	mockMTProxyLSSHClient
	statusOut  string
	statusCode int
	statusErr  error
	webOut     string
	webCode    int
	webErr     error
	ssOut      string
	ssCode     int
	ssErr      error
	cgroups    map[int]string
	commands   []string
}

func (f *appliedSSHFixture) RunCommand(_ context.Context, cmd string) (string, string, int, error) {
	f.commands = append(f.commands, cmd)
	switch {
	case strings.Contains(cmd, "status --json"):
		return f.statusOut, "", f.statusCode, f.statusErr
	case strings.Contains(cmd, "web json"):
		return f.webOut, "", f.webCode, f.webErr
	default:
		return "", "", 1, errors.New("unexpected command")
	}
}

func (f *appliedSSHFixture) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	f.commands = append(f.commands, cmd)
	if strings.Contains(cmd, "ss -ltnp") {
		return f.ssOut, "", f.ssCode, f.ssErr
	}
	if strings.HasPrefix(cmd, "cat /proc/") && strings.HasSuffix(cmd, "/cgroup") {
		var pid int
		if _, err := fmt.Sscanf(cmd, "cat /proc/%d/cgroup", &pid); err == nil {
			if output, ok := f.cgroups[pid]; ok {
				return output, "", 0, nil
			}
		}
		return "", "", 1, nil
	}
	return f.RunCommand(ctx, cmd)
}

const (
	managedNginxCgroup = "0::/system.slice/mtproxyl-pq-nginx.service\n"
	distroNginxCgroup  = "0::/system.slice/nginx.service\n"
)

const (
	appliedStatusHeader  = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	appliedStatusRunning = `{"status":"running","port":443,"domain":"example.test"}`
	appliedWebMTProto    = `{"enabled":false,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`
)

func appliedFixture(ssLines ...string) *appliedSSHFixture {
	return &appliedSSHFixture{
		statusOut: appliedStatusRunning,
		webOut:    appliedWebMTProto,
		ssOut:     appliedStatusHeader + strings.Join(ssLines, "\n") + "\n",
	}
}

func requireOutcome(t *testing.T, state AppliedState, want string, reasonPart string) {
	t.Helper()
	if state.Outcome != want {
		t.Fatalf("outcome = %q, want %q (reason: %s)", state.Outcome, want, state.Reason)
	}
	if reasonPart != "" && !strings.Contains(state.Reason, reasonPart) {
		t.Fatalf("reason = %q, want it to contain %q", state.Reason, reasonPart)
	}
}

func TestVerifyAppliedMTProtoListenerWithEngineProcess(t *testing.T) {
	fixture := appliedFixture(`LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))`)
	state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
	requireOutcome(t, state, OutcomeApplied, "MTProto listener on *:443 with process mtproxyl-telemt")
	if len(fixture.commands) != 3 {
		t.Fatalf("verification issued %d commands (%v), want exactly three (no retry)", len(fixture.commands), fixture.commands)
	}
	if !strings.Contains(fixture.commands[0], "status --json") ||
		!strings.Contains(fixture.commands[1], "web json") ||
		!strings.Contains(fixture.commands[2], "ss -ltnp") {
		t.Fatalf("verification reads = %v, want status, web json, socket truth", fixture.commands)
	}
}

func TestVerifyAppliedNeverAcceptsAStaleListenerAsApplied(t *testing.T) {
	// The saved settings ask for 8443 while the engine still listens on 443:
	// the service echo (status/web json) reports 8443 from settings.conf, so only
	// the socket view can reject this as not applied.
	fixture := &appliedSSHFixture{
		statusOut: `{"status":"running","port":8443}`,
		webOut:    `{"enabled":false,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":8443,"proxy_port":8443,"listen_port":15080,"mtproxy_port":15443}`,
		ssOut:     appliedStatusHeader + `LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
	}
	state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='8443'\n")
	requireOutcome(t, state, OutcomeNotApplied, "no listener on intended MTProto listener *:8443")
}

func TestVerifyAppliedRejectsWrongOwningProcess(t *testing.T) {
	fixture := appliedFixture(`LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=9,fd=4))`)
	state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
	requireOutcome(t, state, OutcomeNotApplied, `held by nginx, not the intended process "mtproxyl-telemt"`)
}

func TestVerifyAppliedStoppedServiceIsDefiniteFailure(t *testing.T) {
	fixture := &appliedSSHFixture{statusOut: `{"status":"stopped","port":443}`}
	state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
	requireOutcome(t, state, OutcomeNotApplied, "not running")
	if len(fixture.commands) != 1 {
		t.Fatalf("stopped service still issued %v, want only the status read", fixture.commands)
	}
}

func TestVerifyAppliedStatusPortDisagreementIsDefiniteFailure(t *testing.T) {
	fixture := &appliedSSHFixture{statusOut: `{"status":"running","port":443}`}
	state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='8443'\n")
	requireOutcome(t, state, OutcomeNotApplied, "reports PROXY_PORT 443, the saved settings intend 8443")
}

func TestVerifyAppliedWebViewContradictionIsDefiniteFailure(t *testing.T) {
	fixture := &appliedSSHFixture{
		statusOut: `{"status":"running","port":443}`,
		webOut:    appliedWebMTProto,
	}
	state := VerifyApplied(context.Background(), fixture, "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\n")
	requireOutcome(t, state, OutcomeNotApplied, `reports proxy_mode "mtproto", the saved settings intend "web"`)
}

func TestVerifyAppliedPortsAndLayoutAreComparedFromWebJSON(t *testing.T) {
	cases := []struct {
		name       string
		webOut     string
		settings   string
		reasonPart string
	}{
		{
			name:       "public port",
			webOut:     `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			settings:   "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\n",
			reasonPart: "reports public_port 443, the saved settings intend 8443",
		},
		{
			name:       "listen port",
			webOut:     `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			settings:   "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\nWEB_LISTEN_PORT='15081'\n",
			reasonPart: "reports listen_port 15080, the saved settings intend 15081",
		},
		{
			name:       "layout",
			webOut:     `{"enabled":true,"proxy_mode":"combined","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			settings:   "PROXY_MODE='combined'\nWEB_LAYOUT='split'\n",
			reasonPart: `reports layout "shared", the saved settings intend "split"`,
		},
		{
			name:       "frontend",
			webOut:     `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"haproxy","layout":"web","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			settings:   "PROXY_MODE='web'\nWEB_PUBLIC_PORT='443'\n",
			reasonPart: `reports frontend "haproxy", the saved settings intend "nginx"`,
		},
		{
			name:       "mtproto enabled flag",
			webOut:     `{"enabled":true,"proxy_mode":"web","mtproto_enabled":true,"frontend":"nginx","layout":"web","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			settings:   "PROXY_MODE='web'\n",
			reasonPart: "reports mtproto_enabled=true, the saved settings intend false",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			fixture := &appliedSSHFixture{
				statusOut: `{"status":"running","port":443}`,
				webOut:    tt.webOut,
				ssOut:     appliedStatusHeader,
			}
			state := VerifyApplied(context.Background(), fixture, tt.settings)
			requireOutcome(t, state, OutcomeNotApplied, tt.reasonPart)
			if len(fixture.commands) != 2 {
				t.Fatalf("a contradictory web view still read sockets: %v", fixture.commands)
			}
		})
	}
}

func TestVerifyAppliedWebModeRequiresPublicAndEngineListeners(t *testing.T) {
	settings := "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\nWEB_LISTEN_PORT='15081'\n"
	webOut := `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15081,"mtproxy_port":15443}`

	t.Run("both", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
				`LISTEN 0 4096 127.0.0.1:15081 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n",
			cgroups: map[int]string{9: managedNginxCgroup},
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeApplied, "WEB public listener on *:8443 with process nginx in unit "+publicWebUnit)
		if !strings.Contains(state.Reason, "WEB engine listener on 127.0.0.1:15081 with process mtproxyl-telemt") {
			t.Fatalf("applied reason omits the engine listener: %s", state.Reason)
		}
	})

	t.Run("public listener absent", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 127.0.0.1:15081 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeNotApplied, "no listener on intended WEB public listener *:8443")
	})

	t.Run("engine listener absent", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeNotApplied, "no listener on intended WEB engine listener 127.0.0.1:15081")
	})
}

func TestVerifyAppliedCombinedModesRequireBothTransports(t *testing.T) {
	t.Run("shared layout uses public proxy port and loopback mtproxy port", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    `{"enabled":true,"proxy_mode":"combined","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
				`LISTEN 0 4096 127.0.0.1:15443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=5))` + "\n" +
				`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
			cgroups: map[int]string{9: managedNginxCgroup},
		}
		state := VerifyApplied(context.Background(), fixture, "PROXY_MODE='combined'\n")
		requireOutcome(t, state, OutcomeApplied, "MTProto listener on 127.0.0.1:15443 with process mtproxyl-telemt")
		if !strings.Contains(state.Reason, "WEB public listener on *:443 with process nginx") {
			t.Fatalf("applied reason omits the shared public listener: %s", state.Reason)
		}
	})

	t.Run("split layout uses proxy and web public ports", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":8443}`,
			webOut:    `{"enabled":true,"proxy_mode":"combined","mtproto_enabled":true,"frontend":"nginx","layout":"split","public_port":9443,"proxy_port":8443,"listen_port":15080,"mtproxy_port":15443}`,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=5))` + "\n" +
				`LISTEN 0 4096 0.0.0.0:9443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
				`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
			cgroups: map[int]string{9: managedNginxCgroup},
		}
		state := VerifyApplied(context.Background(), fixture, "PROXY_MODE='combined'\nWEB_LAYOUT='split'\nPROXY_PORT='8443'\nWEB_PUBLIC_PORT='9443'\n")
		requireOutcome(t, state, OutcomeApplied, "MTProto listener on 0.0.0.0:8443 with process mtproxyl-telemt")
		if !strings.Contains(state.Reason, "WEB public listener on *:9443 with process nginx") {
			t.Fatalf("applied reason omits the split public listener: %s", state.Reason)
		}
	})

	t.Run("missing mtproto listener is not applied", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    `{"enabled":true,"proxy_mode":"combined","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
				`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, "PROXY_MODE='combined'\n")
		requireOutcome(t, state, OutcomeNotApplied, "no listener on intended MTProto listener 127.0.0.1:15443")
	})
}

func TestVerifyAppliedUsesTheConfiguredEngineProcessName(t *testing.T) {
	cases := []struct {
		name     string
		settings string
		process  string
	}{
		{
			name:     "standard name",
			settings: "PROXY_PORT='443'\n",
			process:  "mtproxyl-telemt",
		},
		{
			name:     "random name",
			settings: "PROXY_PORT='443'\nENGINE_SERVICE_NAMING='random'\nENGINE_SERVICE_NAME='netrelayd'\n",
			process:  "netrelayd",
		},
		{
			name:     "random name truncated to the kernel comm limit",
			settings: "PROXY_PORT='443'\nENGINE_SERVICE_NAMING='random'\nENGINE_SERVICE_NAME='abcdefghijklmnopqrstuvwxyz'\n",
			process:  "abcdefghijklmno",
		},
		{
			name:     "mtdd standard name",
			settings: "PROXY_PORT='443'\nENGINE_KIND='mtdd'\n",
			process:  "mtproxyl-mtdd",
		},
		{
			name:     "mtdd configured name",
			settings: "PROXY_PORT='443'\nENGINE_KIND='mtdd'\nMTDD_SERVICE_NAME='mtddmgr'\n",
			process:  "mtddmgr",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			fixture := appliedFixture(`LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("` + tt.process + `",pid=41,fd=6))`)
			state := VerifyApplied(context.Background(), fixture, tt.settings)
			requireOutcome(t, state, OutcomeApplied, "with process "+tt.process)
		})
	}
}

func TestVerifyAppliedUnknownWhenVerificationCannotRun(t *testing.T) {
	t.Run("status command fails", func(t *testing.T) {
		fixture := &appliedSSHFixture{statusErr: errors.New("dial failed"), statusCode: -1}
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "could not read mtproxyl status --json")
	})
	t.Run("status output is not json", func(t *testing.T) {
		fixture := &appliedSSHFixture{statusOut: "ok"}
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "did not return a readable service view")
	})
	t.Run("status omits running state", func(t *testing.T) {
		fixture := &appliedSSHFixture{statusOut: `{"port":443}`}
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "did not report the service state and port")
	})
	t.Run("web command exits nonzero", func(t *testing.T) {
		fixture := &appliedSSHFixture{statusOut: appliedStatusRunning, webCode: 1}
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "mtproxyl web json failed with exit code 1")
	})
	t.Run("web view omits a required field", func(t *testing.T) {
		fixture := &appliedSSHFixture{statusOut: appliedStatusRunning, webOut: `{"enabled":false}`}
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "did not report")
	})
	t.Run("socket command fails", func(t *testing.T) {
		fixture := appliedFixture()
		fixture.ssCode = 1
		fixture.ssOut = ""
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "listening sockets (ss -ltnp) failed with exit code 1")
	})
	t.Run("socket output is unreadable", func(t *testing.T) {
		fixture := appliedFixture()
		fixture.ssOut = "not ss output"
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "did not contain ss output")
	})
	t.Run("listener process is not exposed", func(t *testing.T) {
		fixture := appliedFixture(`LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*`)
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "does not expose its process")
	})
	t.Run("no client", func(t *testing.T) {
		state := VerifyApplied(context.Background(), nil, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeUnknown, "could not run")
	})
}

func TestVerifyAppliedUnsupportedSettingsShapesAreUnknown(t *testing.T) {
	cases := []struct {
		name       string
		settings   string
		webOut     string
		reasonPart string
		reads      int
	}{
		{
			name:       "reanimator mode",
			settings:   "MTPROXYL_MODE='reanimator'\n",
			reasonPart: "MTPROXYL_MODE is reanimator",
			reads:      1,
		},
		{
			name:       "docker engine backend",
			settings:   "ENGINE_BACKEND='docker'\n",
			reasonPart: "Docker-published port",
			reads:      1,
		},
		{
			name:       "haproxy frontend",
			settings:   "PROXY_MODE='web'\nWEB_FRONTEND='haproxy'\n",
			webOut:     `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"haproxy","layout":"web","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			reasonPart: "haproxy WEB frontend",
			reads:      2,
		},
		{
			name:       "mtdd native tls",
			settings:   "PROXY_MODE='web'\nENGINE_KIND='mtdd'\nMTDD_OWN_TLS='true'\n",
			reasonPart: "mtdd native TLS",
			reads:      1,
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			fixture := &appliedSSHFixture{statusOut: appliedStatusRunning, webOut: tt.webOut}
			state := VerifyApplied(context.Background(), fixture, tt.settings)
			requireOutcome(t, state, OutcomeUnknown, tt.reasonPart)
			if len(fixture.commands) != tt.reads {
				t.Fatalf("unsupported shape read %v, want %d", fixture.commands, tt.reads)
			}
		})
	}
}

// TestVerifyAppliedDefaultsToUnknownForUncertifiedSettings proves the inverted
// policy: the socket evidence certifies listener placement only, so any saved
// value outside the certified listener/topology set forces unknown rather than
// letting a matching socket stand for a matching configuration.
func TestVerifyAppliedDefaultsToUnknownForUncertifiedSettings(t *testing.T) {
	webOut := `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443,"base_path":"newpath","base_path_saved":"newpath","path_supported":true}`
	settings := "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\n"
	ss := appliedStatusHeader +
		`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
		`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n"
	fixtureFor := func() *appliedSSHFixture {
		return &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut:     ss,
			cgroups:   map[int]string{9: managedNginxCgroup},
		}
	}

	t.Run("transport-only document is applied", func(t *testing.T) {
		state := VerifyApplied(context.Background(), fixtureFor(), settings)
		requireOutcome(t, state, OutcomeApplied, "WEB public listener on *:8443 with process nginx in unit "+publicWebUnit)
	})
	t.Run("unchanged sockets with a changed base path is unknown", func(t *testing.T) {
		fixture := fixtureFor()
		state := VerifyApplied(context.Background(), fixture, settings+"WEB_BASE_PATH='newpath'\n")
		requireOutcome(t, state, OutcomeUnknown, "WEB_BASE_PATH")
		if !strings.Contains(state.Reason, "which the listening sockets cannot certify") {
			t.Fatalf("unknown reason does not say what the sockets cannot certify: %s", state.Reason)
		}
		if !strings.Contains(state.Reason, "confirmed WEB public listener") {
			t.Fatalf("unknown reason does not state the part that was verified: %s", state.Reason)
		}
	})
	t.Run("clearing a base path is an asserted value and stays unknown", func(t *testing.T) {
		state := VerifyApplied(context.Background(), fixtureFor(), settings+"WEB_BASE_PATH=''\n")
		requireOutcome(t, state, OutcomeUnknown, "WEB_BASE_PATH")
	})
	t.Run("WEB_DOMAIN is an uncertified WEB value too", func(t *testing.T) {
		state := VerifyApplied(context.Background(), fixtureFor(), "PROXY_MODE='web'\nWEB_DOMAIN='web.example.test'\nWEB_PUBLIC_PORT='8443'\n")
		requireOutcome(t, state, OutcomeUnknown, "WEB_DOMAIN")
	})
	t.Run("any other written setting defaults to unknown", func(t *testing.T) {
		state := VerifyApplied(context.Background(), fixtureFor(), settings+"WEB_CARRIER='https'\n")
		requireOutcome(t, state, OutcomeUnknown, "WEB_CARRIER")
	})
	t.Run("an unmeasured future key stays unknown without a whitelist change", func(t *testing.T) {
		state := VerifyApplied(context.Background(), fixtureFor(), settings+"FUTURE_TRANSPORT_FLAG='on'\n")
		requireOutcome(t, state, OutcomeUnknown, "FUTURE_TRANSPORT_FLAG")
	})
	t.Run("attribution read failure keeps a transport-only save unknown", func(t *testing.T) {
		fixture := fixtureFor()
		fixture.cgroups = nil
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeUnknown, "could not be attributed to the managed frontend unit "+publicWebUnit)
	})
	t.Run("malformed cgroup output keeps attribution unknown", func(t *testing.T) {
		fixture := fixtureFor()
		fixture.cgroups = map[int]string{9: "not a cgroup line\n"}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeUnknown, "returned no controller path")
	})
}

// blockingStatusClient blocks the status read until its context is done, which
// is what proves a hung verification does not leave the caller waiting.
type blockingStatusClient struct {
	appliedSSHFixture
}

func (c *blockingStatusClient) RunCommand(ctx context.Context, _ string) (string, string, int, error) {
	<-ctx.Done()
	return "", "", -1, ctx.Err()
}

func TestVerifyAppliedHonorsTheCallerDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	started := time.Now()
	state := VerifyApplied(ctx, &blockingStatusClient{}, "PROXY_PORT='443'\n")
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("verification waited %s past a 40ms deadline", elapsed)
	}
	requireOutcome(t, state, OutcomeUnknown, "timed out")
}

func TestParseIntendedSettingsFollowsLoaderGrammarAndDefaults(t *testing.T) {
	cases := []struct {
		name        string
		settings    string
		wantMode    string
		wantLayout  string
		wantPorts   []int
		unsupported string
	}{
		{
			name:      "empty document uses defaults",
			settings:  "",
			wantMode:  "mtproto",
			wantPorts: []int{443},
		},
		{
			name:      "double quoted port",
			settings:  "PROXY_PORT=\"8443\"\n",
			wantMode:  "mtproto",
			wantPorts: []int{8443},
		},
		{
			name:      "unquoted port",
			settings:  "PROXY_PORT=8443\n",
			wantMode:  "mtproto",
			wantPorts: []int{8443},
		},
		{
			name:      "duplicate key last value wins",
			settings:  "PROXY_PORT='8443'\nPROXY_PORT='9443'\n",
			wantMode:  "mtproto",
			wantPorts: []int{9443},
		},
		{
			name:      "inline comment line is not read",
			settings:  "PROXY_PORT='8443' # note\n",
			wantMode:  "mtproto",
			wantPorts: []int{443},
		},
		{
			name:      "final line without newline is not read",
			settings:  "PROXY_PORT='8443'",
			wantMode:  "mtproto",
			wantPorts: []int{443},
		},
		{
			name:      "windows line ending is not read",
			settings:  "PROXY_PORT='8443'\r\n",
			wantMode:  "mtproto",
			wantPorts: []int{443},
		},
		{
			name:      "out of range port falls back to default",
			settings:  "PROXY_PORT='70000'\n",
			wantMode:  "mtproto",
			wantPorts: []int{443},
		},
		{
			name:      "non numeric port falls back to default",
			settings:  "PROXY_PORT='https'\n",
			wantMode:  "mtproto",
			wantPorts: []int{443},
		},
		{
			name:      "comment only document uses defaults",
			settings:  "# nothing here\n\n",
			wantMode:  "mtproto",
			wantPorts: []int{443},
		},
		{
			name:       "web_enabled derives combined",
			settings:   "WEB_ENABLED='true'\n",
			wantMode:   "combined",
			wantLayout: "shared",
			wantPorts:  []int{15443, 443, 15080},
		},
		{
			name:      "proxy mode wins over web_enabled",
			settings:  "PROXY_MODE='mtproto'\nWEB_ENABLED='true'\n",
			wantMode:  "mtproto",
			wantPorts: []int{443},
		},
		{
			name:      "unknown proxy mode derives from web_enabled",
			settings:  "PROXY_MODE='bogus'\nWEB_ENABLED='true'\n",
			wantMode:  "combined",
			wantPorts: []int{15443, 443, 15080},
		},
		{
			name:      "web mode expects web public and engine listeners",
			settings:  "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\nWEB_LISTEN_PORT='15081'\n",
			wantMode:  "web",
			wantPorts: []int{8443, 15081},
		},
		{
			name:       "combined shared uses proxy port as public and mtproxy port",
			settings:   "PROXY_MODE='combined'\nPROXY_PORT='9443'\nWEB_MTPROXY_PORT='15444'\n",
			wantMode:   "combined",
			wantLayout: "shared",
			wantPorts:  []int{15444, 9443, 15080},
		},
		{
			name:       "combined split uses proxy and web public ports",
			settings:   "PROXY_MODE='combined'\nWEB_LAYOUT='split'\nPROXY_PORT='8443'\nWEB_PUBLIC_PORT='9443'\n",
			wantMode:   "combined",
			wantLayout: "split",
			wantPorts:  []int{8443, 9443, 15080},
		},
		{
			name:      "mtdd unknown engine kind falls back to telemt",
			settings:  "ENGINE_KIND='other'\nPROXY_PORT='8443'\n",
			wantMode:  "mtproto",
			wantPorts: []int{8443},
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			intended := parseIntendedSettings(tt.settings)
			if intended.mode != tt.wantMode {
				t.Fatalf("mode = %q, want %q", intended.mode, tt.wantMode)
			}
			if tt.wantLayout != "" && intended.layout != tt.wantLayout {
				t.Fatalf("layout = %q, want %q", intended.layout, tt.wantLayout)
			}
			expectations, unsupported := intended.listenerExpectations()
			if unsupported != "" {
				t.Fatalf("unexpected unsupported reason: %s", unsupported)
			}
			var ports []int
			for _, expectation := range expectations {
				ports = append(ports, expectation.port)
			}
			if len(ports) != len(tt.wantPorts) {
				t.Fatalf("expectation ports = %v, want %v", ports, tt.wantPorts)
			}
			for index, want := range tt.wantPorts {
				if ports[index] != want {
					t.Fatalf("expectation ports = %v, want %v", ports, tt.wantPorts)
				}
			}
		})
	}
}

func TestParseSocketListenersReadsLocalPortAndProcesses(t *testing.T) {
	output := appliedStatusHeader +
		`LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=9,fd=4),("nginx",pid=10,fd=5))` + "\n" +
		`LISTEN 0 4096 [::]:443 [::]:* users:(("nginx",pid=9,fd=6))` + "\n" +
		`LISTEN 0 4096 127.0.0.1:15443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n" +
		`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:*` + "\n"
	listeners, err := parseSocketListeners(output)
	if err != nil {
		t.Fatalf("parseSocketListeners: %v", err)
	}
	if len(listeners) != 4 {
		t.Fatalf("listeners = %d, want 4: %+v", len(listeners), listeners)
	}
	if listeners[0].port != 443 || listeners[0].address != "0.0.0.0" || len(listeners[0].processes) != 2 || listeners[0].processes[0].name != "nginx" || listeners[0].processes[0].pid != 9 || listeners[0].processes[1].pid != 10 {
		t.Fatalf("first listener = %+v", listeners[0])
	}
	if listeners[1].port != 443 || listeners[1].address != "::" || listeners[1].processes[0].name != "nginx" || listeners[1].processes[0].pid != 9 {
		t.Fatalf("ipv6 listener = %+v", listeners[1])
	}
	if listeners[2].port != 15443 || listeners[2].address != "127.0.0.1" || listeners[2].processes[0].name != "mtproxyl-telemt" || listeners[2].processes[0].pid != 41 {
		t.Fatalf("engine listener = %+v", listeners[2])
	}
	if listeners[3].port != 15080 || listeners[3].address != "127.0.0.1" || len(listeners[3].processes) != 0 {
		t.Fatalf("listener without process info = %+v", listeners[3])
	}

	headerOnly, err := parseSocketListeners(appliedStatusHeader)
	if err != nil || len(headerOnly) != 0 {
		t.Fatalf("header-only output = %+v, err %v; want an empty valid list", headerOnly, err)
	}
	for _, bad := range []string{"", "ok", "LISTEN bad line\n", "LISTEN 0 4096 localhost:https 0.0.0.0:*\n", "LISTEN 0 4096 localhost\n", "LISTEN 0 4096 0.0.0.0:\n", "LISTEN 0 4096 not-an-ip:443 0.0.0.0:*\n"} {
		if _, err := parseSocketListeners(bad); err == nil {
			t.Fatalf("parseSocketListeners(%q) accepted an unreadable view", bad)
		}
	}
}

func TestVerifyAppliedMatchesObservedLocalAddressAndBind(t *testing.T) {
	engine := func(address string) string {
		return `LISTEN 0 4096 ` + address + ` 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))`
	}
	t.Run("specific bind positive", func(t *testing.T) {
		fixture := appliedFixture(engine("192.0.2.17:443"))
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\nPROXY_BIND_IP='192.0.2.17'\n")
		requireOutcome(t, state, OutcomeApplied, "MTProto listener on 192.0.2.17:443 with process mtproxyl-telemt")
	})
	t.Run("stale bind is a definite old-bind contradiction", func(t *testing.T) {
		fixture := appliedFixture(engine("192.0.2.17:443"))
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\nPROXY_BIND_IP='192.0.2.18'\n")
		requireOutcome(t, state, OutcomeNotApplied, "intended MTProto listener 192.0.2.18:443 is bound at 192.0.2.17:443")
		if !strings.Contains(state.Reason, "not the intended local address") {
			t.Fatalf("reason does not name the bind contradiction: %s", state.Reason)
		}
	})
	t.Run("wildcard listener does not satisfy a specific bind", func(t *testing.T) {
		fixture := appliedFixture(engine("0.0.0.0:443"))
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\nPROXY_BIND_IP='192.0.2.17'\n")
		requireOutcome(t, state, OutcomeNotApplied, "intended MTProto listener 192.0.2.17:443 is bound at 0.0.0.0:443")
	})
	t.Run("specific listener does not satisfy the wildcard default", func(t *testing.T) {
		fixture := appliedFixture(engine("192.0.2.17:443"))
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeNotApplied, "intended MTProto listener *:443 is bound at 192.0.2.17:443")
	})
	t.Run("ipv6 wildcard satisfies the unbound default", func(t *testing.T) {
		fixture := appliedFixture(engine("[::]:443"))
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeApplied, "MTProto listener on *:443 with process mtproxyl-telemt")
	})
	t.Run("star wildcard satisfies the unbound default", func(t *testing.T) {
		fixture := appliedFixture(engine("*:443"))
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\n")
		requireOutcome(t, state, OutcomeApplied, "MTProto listener on *:443 with process mtproxyl-telemt")
	})
	t.Run("star wildcard does not satisfy a specific bind", func(t *testing.T) {
		fixture := appliedFixture(engine("*:443"))
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\nPROXY_BIND_IP='192.0.2.17'\n")
		requireOutcome(t, state, OutcomeNotApplied, "intended MTProto listener 192.0.2.17:443 is bound at *:443")
	})
	t.Run("same port changed SNI setting is unknown, not applied", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443,"domain":"new.example.test"}`,
			webOut:    appliedWebMTProto,
			ssOut:     appliedStatusHeader + engine("0.0.0.0:443") + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\nPROXY_DOMAIN='new.example.test'\n")
		requireOutcome(t, state, OutcomeUnknown, "PROXY_DOMAIN")
		if !strings.Contains(state.Reason, "which the listening sockets cannot certify") {
			t.Fatalf("reason does not name the uncertified runtime settings: %s", state.Reason)
		}
	})
	t.Run("same port changed engine limit is unknown, not applied", func(t *testing.T) {
		fixture := appliedFixture(engine("0.0.0.0:443"))
		state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\nPROXY_CONCURRENCY='4096'\n")
		requireOutcome(t, state, OutcomeUnknown, "PROXY_CONCURRENCY")
	})
	t.Run("listener endpoint with observed bind uses the intended address in the engine listener", func(t *testing.T) {
		settings := "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\nWEB_LISTEN_ADDR='192.0.2.20'\nWEB_LISTEN_PORT='15081'\n"
		webOut := `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15081,"mtproxy_port":15443}`
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
				`LISTEN 0 4096 192.0.2.20:15081 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n",
			cgroups: map[int]string{9: managedNginxCgroup},
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeApplied, "WEB engine listener on 192.0.2.20:15081 with process mtproxyl-telemt")
	})
}

func TestVerifyAppliedWebPublicListenerMustBelongToManagedFrontend(t *testing.T) {
	webOut := `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`
	settings := "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\n"
	managedSocket := `LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=9,fd=4))`
	oldManagedSocket := `LISTEN 0 4096 0.0.0.0:9443 0.0.0.0:* users:(("nginx",pid=9,fd=4))`
	engineSocket := `LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))`

	t.Run("managed nginx attributed to its unit is applied", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut:     appliedStatusHeader + managedSocket + "\n" + engineSocket + "\n",
			cgroups:   map[int]string{9: managedNginxCgroup},
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeApplied, "WEB public listener on *:8443 with process nginx in unit "+publicWebUnit)
	})
	t.Run("unrelated distro nginx on the public port is unknown", func(t *testing.T) {
		// Same process name as the managed frontend, different unit: the
		// socket table alone cannot tell the two apart, so attribution fails
		// closed instead of certifying a matching name.
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=23,fd=8))` + "\n" +
				oldManagedSocket + "\n" + engineSocket + "\n",
			cgroups: map[int]string{23: distroNginxCgroup, 9: managedNginxCgroup},
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeUnknown, "could not be attributed to the managed frontend unit "+publicWebUnit)
		if !strings.Contains(state.Reason, "pid 23") {
			t.Fatalf("unknown reason does not name the unattributed process: %s", state.Reason)
		}
	})
	t.Run("two nginx instances with attribution unreadable stays unknown", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=23,fd=8))` + "\n" +
				oldManagedSocket + "\n" + engineSocket + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeUnknown, "could not be attributed to the managed frontend unit "+publicWebUnit)
	})
	t.Run("worker pid exposed in the row is attributed through its unit cgroup", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=10,fd=4))` + "\n" +
				engineSocket + "\n",
			cgroups: map[int]string{10: managedNginxCgroup},
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeApplied, "in unit "+publicWebUnit)
	})
	t.Run("unrelated caddy on public port is not applied", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("caddy",pid=23,fd=8))` + "\n" +
				oldManagedSocket + "\n" + engineSocket + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeNotApplied, `intended WEB public listener *:8443 is held by caddy, not the intended process "nginx"`)
	})
	t.Run("public listener without exposed owner is unknown", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    webOut,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:*` + "\n" +
				engineSocket + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, settings)
		requireOutcome(t, state, OutcomeUnknown, "does not expose its process")
	})
	t.Run("configured caddy front is unknown, not not_applied", func(t *testing.T) {
		caddySettings := settings + "FRONT_SERVER='caddy'\n"
		caddyView := `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","front":"caddy","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    caddyView,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("caddy",pid=24,fd=9))` + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, caddySettings)
		requireOutcome(t, state, OutcomeUnknown, "does not cover the caddy WEB frontend")
		if len(fixture.commands) != 2 {
			t.Fatalf("configured caddy read %v, want status and web json only", fixture.commands)
		}
	})
	t.Run("configured caddy front contradicted by the service view is not_applied", func(t *testing.T) {
		caddySettings := settings + "FRONT_SERVER='caddy'\n"
		contradictingView := `{"enabled":true,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","front":"caddy","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    contradictingView,
		}
		state := VerifyApplied(context.Background(), fixture, caddySettings)
		requireOutcome(t, state, OutcomeNotApplied, `reports proxy_mode "mtproto", the saved settings intend "web"`)
	})
	t.Run("combined shared public port requires attributed nginx", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":443}`,
			webOut:    `{"enabled":true,"proxy_mode":"combined","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("caddy",pid=23,fd=8))` + "\n" +
				`LISTEN 0 4096 127.0.0.1:15443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=5))` + "\n" +
				`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, "PROXY_MODE='combined'\n")
		requireOutcome(t, state, OutcomeNotApplied, `intended WEB public listener *:443 is held by caddy, not the intended process "nginx"`)
	})
	t.Run("combined split public port requires attributed nginx", func(t *testing.T) {
		fixture := &appliedSSHFixture{
			statusOut: `{"status":"running","port":8443}`,
			webOut:    `{"enabled":true,"proxy_mode":"combined","mtproto_enabled":true,"frontend":"nginx","layout":"split","public_port":9443,"proxy_port":8443,"listen_port":15080,"mtproxy_port":15443}`,
			ssOut: appliedStatusHeader +
				`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=5))` + "\n" +
				`LISTEN 0 4096 0.0.0.0:9443 0.0.0.0:* users:(("caddy",pid=23,fd=8))` + "\n" +
				`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
		}
		state := VerifyApplied(context.Background(), fixture, "PROXY_MODE='combined'\nWEB_LAYOUT='split'\nPROXY_PORT='8443'\nWEB_PUBLIC_PORT='9443'\n")
		requireOutcome(t, state, OutcomeNotApplied, `intended WEB public listener *:9443 is held by caddy, not the intended process "nginx"`)
	})
}

func TestVerifyAppliedRejectsInvalidProxyBind(t *testing.T) {
	for _, value := range []string{"0.0.0.0", "not-an-ip", "::1"} {
		t.Run(value, func(t *testing.T) {
			fixture := &appliedSSHFixture{statusOut: appliedStatusRunning}
			state := VerifyApplied(context.Background(), fixture, "PROXY_PORT='443'\nPROXY_BIND_IP='"+value+"'\n")
			requireOutcome(t, state, OutcomeUnknown, "PROXY_BIND_IP is not a valid local IPv4 bind address")
			if len(fixture.commands) != 1 {
				t.Fatalf("invalid bind read more than status: %v", fixture.commands)
			}
		})
	}
}
