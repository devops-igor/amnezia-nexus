package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// alternateCompanionPort is the safe companion port expected beside a retained
// or requested primary that itself uses the default companion port 24443.
const alternateCompanionPort = 24444

// TestParseManagedTemplateAcceptedCompanionPairs pins the retained listener
// pairs the strict recognizer admits: the default companion, the legacy
// companion on either a normal or a retained primary, and a retained primary
// that occupies the default companion port beside the alternate safe companion.
func TestParseManagedTemplateAcceptedCompanionPairs(t *testing.T) {
	key, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	cases := []struct {
		name      string
		primary   int
		companion int
	}{
		{name: "default companion", primary: 443, companion: managedCompanionPort},
		{name: "legacy companion", primary: 443, companion: legacyManagedCompanionPort},
		{name: "retained primary with legacy companion", primary: managedCompanionPort, companion: legacyManagedCompanionPort},
		{name: "retained primary with alternate companion", primary: managedCompanionPort, companion: alternateCompanionPort},
		{name: "legacy companion port as primary", primary: legacyManagedCompanionPort, companion: managedCompanionPort},
		{name: "alternate port as primary", primary: alternateCompanionPort, companion: managedCompanionPort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rendered, err := RenderXrayConfig(
				tc.primary,
				tc.companion,
				"example.com",
				managedRealityDestination("example.com"),
				key,
				[]string{"0123456789abcdef"},
				[]XrayClient{{ID: "11111111-2222-4333-8444-555555555555", Email: "alice", Flow: "xtls-rprx-vision"}},
			)
			if err != nil {
				t.Fatalf("RenderXrayConfig: %v", err)
			}
			parsed, err := parseManagedTemplate(rendered)
			if err != nil {
				t.Fatalf("parseManagedTemplate(%d/%d): %v", tc.primary, tc.companion, err)
			}
			if parsed.Inbounds[0].Port != tc.primary || parsed.Inbounds[1].Port != tc.companion {
				t.Fatalf("parsed ports = %d, %d; want %d, %d", parsed.Inbounds[0].Port, parsed.Inbounds[1].Port, tc.primary, tc.companion)
			}
		})
	}
}

// TestParseManagedTemplateRefusals pins the strict managed-template recognizer:
// every unknown, duplicate, missing, malformed or non-template field is refused
// with the field path, while the complete RenderXrayConfig template is
// accepted.
func TestParseManagedTemplateRefusals(t *testing.T) {
	base := managedTemplateConfig(t, "example.com", []XrayClient{
		{ID: "11111111-2222-4333-8444-555555555555", Flow: "xtls-rprx-vision", Email: "alice"},
	})

	top := func(doc map[string]any) map[string]any { return doc }
	inbound := func(doc map[string]any, i int) map[string]any {
		return doc["inbounds"].([]any)[i].(map[string]any)
	}
	settings := func(doc map[string]any, i int) map[string]any {
		return inbound(doc, i)["settings"].(map[string]any)
	}
	stream := func(doc map[string]any, i int) map[string]any {
		return inbound(doc, i)["streamSettings"].(map[string]any)
	}
	reality := func(doc map[string]any, i int) map[string]any {
		return inboundRealityMaps(t, doc)[i]
	}
	client0 := func(doc map[string]any, i int) map[string]any {
		return settings(doc, i)["clients"].([]any)[0].(map[string]any)
	}

	const (
		missing = "is missing from the managed template"
		unknown = "is not part of the managed template"
	)
	type refusal struct {
		name   string
		raw    []byte
		mutate func(doc map[string]any)
		want   string
	}
	rows := []refusal{
		{name: "malformed json", raw: []byte(`{"inbounds": [`), want: "not valid JSON"},
		{name: "non-object root", raw: []byte(`[]`), want: "configuration is not a JSON object"},
		{name: "null root", raw: []byte(`null`), want: "configuration is null, not a JSON object"},
		{name: "trailing data", raw: append(append([]byte(nil), base...), []byte("\n{}")...), want: "not valid JSON"},
		{name: "duplicate top-level field", raw: bytes.Replace(base, []byte(`"log": {`), []byte(`"log": {"loglevel":"none"}, "log": {`), 1), want: `names field "log" more than once`},
		{name: "unknown top-level field", mutate: func(doc map[string]any) { top(doc)["dns"] = map[string]any{} }, want: "configuration.dns " + unknown},
		{name: "missing log", mutate: func(doc map[string]any) { delete(doc, "log") }, want: "configuration.log " + missing},
		{name: "log not object", mutate: func(doc map[string]any) { doc["log"] = "none" }, want: "log is not a JSON object"},
		{name: "log unknown field", mutate: func(doc map[string]any) { doc["log"].(map[string]any)["extra"] = 1 }, want: "log.extra " + unknown},
		{name: "loglevel non-string", mutate: func(doc map[string]any) { doc["log"].(map[string]any)["loglevel"] = 1 }, want: "log.loglevel is not a string"},
		{name: "loglevel null", mutate: func(doc map[string]any) { doc["log"].(map[string]any)["loglevel"] = nil }, want: "log.loglevel is null"},
		{name: "loglevel empty", mutate: func(doc map[string]any) { doc["log"].(map[string]any)["loglevel"] = " " }, want: "log.loglevel is empty"},
		{name: "inbounds not array", mutate: func(doc map[string]any) { doc["inbounds"] = map[string]any{} }, want: "inbounds is not a JSON array"},
		{name: "inbounds null", mutate: func(doc map[string]any) { doc["inbounds"] = nil }, want: "inbounds is null"},
		{name: "one listener", mutate: func(doc map[string]any) { doc["inbounds"] = doc["inbounds"].([]any)[:1] }, want: "inbounds has 1 listeners"},
		{name: "extra listener", mutate: func(doc map[string]any) {
			inbounds := doc["inbounds"].([]any)
			doc["inbounds"] = append(inbounds, inbounds[0])
		}, want: "inbounds has 3 listeners"},
		{name: "inbound not object", mutate: func(doc map[string]any) { doc["inbounds"].([]any)[0] = "x" }, want: "inbounds[0] is not a JSON object"},
		{name: "inbound unknown field", mutate: func(doc map[string]any) { inbound(doc, 0)["tag"] = "x" }, want: "inbounds[0].tag " + unknown},
		{name: "inbound missing field", mutate: func(doc map[string]any) { delete(inbound(doc, 0), "protocol") }, want: "inbounds[0].protocol " + missing},
		{name: "port non-integer", mutate: func(doc map[string]any) { inbound(doc, 0)["port"] = "8443" }, want: "inbounds[0].port is not an integer"},
		{name: "port null", mutate: func(doc map[string]any) { inbound(doc, 0)["port"] = nil }, want: "inbounds[0].port is null"},
		{name: "port out of range", mutate: func(doc map[string]any) { inbound(doc, 0)["port"] = 70000 }, want: "is not a listening port"},
		{name: "protocol wrong", mutate: func(doc map[string]any) { inbound(doc, 0)["protocol"] = "vmess" }, want: "vless listener"},
		{name: "settings not object", mutate: func(doc map[string]any) { inbound(doc, 0)["settings"] = "x" }, want: "inbounds[0].settings is not a JSON object"},
		{name: "settings null", mutate: func(doc map[string]any) { inbound(doc, 0)["settings"] = nil }, want: "inbounds[0].settings is null, not a JSON object"},
		{name: "settings missing field", mutate: func(doc map[string]any) { delete(settings(doc, 0), "decryption") }, want: "inbounds[0].settings.decryption " + missing},
		{name: "decryption wrong", mutate: func(doc map[string]any) { settings(doc, 0)["decryption"] = "aes" }, want: "REALITY decryption"},
		{name: "clients null", mutate: func(doc map[string]any) { settings(doc, 0)["clients"] = nil }, want: "inbounds[0].settings.clients is null"},
		{name: "clients not array", mutate: func(doc map[string]any) { settings(doc, 0)["clients"] = "x" }, want: "inbounds[0].settings.clients is not a JSON array"},
		{name: "client not object", mutate: func(doc map[string]any) { settings(doc, 0)["clients"] = []any{"x"} }, want: "inbounds[0].settings.clients[0] is not a JSON object"},
		{name: "client missing id", mutate: func(doc map[string]any) { delete(client0(doc, 0), "id") }, want: "clients[0].id " + missing},
		{name: "client unknown field", mutate: func(doc map[string]any) { client0(doc, 0)["level"] = 0 }, want: "clients[0].level " + unknown},
		{name: "client id empty", mutate: func(doc map[string]any) { client0(doc, 0)["id"] = " " }, want: "clients[0].id is empty"},
		{name: "client id non-string", mutate: func(doc map[string]any) { client0(doc, 0)["id"] = 1 }, want: "clients[0].id is not a string"},
		{name: "client flow non-string", mutate: func(doc map[string]any) { client0(doc, 0)["flow"] = 1 }, want: "clients[0].flow is not a string"},
		{name: "client email null", mutate: func(doc map[string]any) { client0(doc, 0)["email"] = nil }, want: "clients[0].email is null"},
		{name: "streamSettings not object", mutate: func(doc map[string]any) { inbound(doc, 0)["streamSettings"] = "x" }, want: "inbounds[0].streamSettings is not a JSON object"},
		{name: "streamSettings missing field", mutate: func(doc map[string]any) { delete(stream(doc, 0), "security") }, want: "inbounds[0].streamSettings.security " + missing},
		{name: "network wrong", mutate: func(doc map[string]any) { stream(doc, 0)["network"] = "ws" }, want: "plain tcp transport"},
		{name: "security wrong", mutate: func(doc map[string]any) { stream(doc, 0)["security"] = "tls" }, want: "reality security"},
		{name: "tcpSettings framing field", mutate: func(doc map[string]any) {
			stream(doc, 0)["tcpSettings"] = map[string]any{"acceptProxyProtocol": true}
		}, want: "inbounds[0].streamSettings.tcpSettings " + unknown},
		{name: "realitySettings not object", mutate: func(doc map[string]any) { stream(doc, 0)["realitySettings"] = "x" }, want: "realitySettings is not a JSON object"},
		{name: "realitySettings null", mutate: func(doc map[string]any) { stream(doc, 0)["realitySettings"] = nil }, want: "realitySettings is null, not a JSON object"},
		{name: "realitySettings missing field", mutate: func(doc map[string]any) { delete(reality(doc, 0), "show") }, want: "realitySettings.show " + missing},
		{name: "show non-boolean", mutate: func(doc map[string]any) { reality(doc, 0)["show"] = "no" }, want: "realitySettings.show is not a boolean"},
		{name: "show null", mutate: func(doc map[string]any) { reality(doc, 0)["show"] = nil }, want: "realitySettings.show is null"},
		{name: "xver non-integer", mutate: func(doc map[string]any) { reality(doc, 0)["xver"] = "0" }, want: "realitySettings.xver is not an integer"},
		{name: "xver framing", mutate: func(doc map[string]any) { reality(doc, 0)["xver"] = 1 }, want: "unframed origin"},
		{name: "serverNames not array", mutate: func(doc map[string]any) { reality(doc, 0)["serverNames"] = "example.com" }, want: "realitySettings.serverNames is not a JSON array"},
		{name: "serverNames null", mutate: func(doc map[string]any) { reality(doc, 0)["serverNames"] = nil }, want: "realitySettings.serverNames is null"},
		{name: "serverNames alias", mutate: func(doc map[string]any) {
			reality(doc, 0)["serverNames"] = []any{"example.com", "alias.example.net"}
		}, want: "serverNames has 2 entries"},
		{name: "serverNames non-string", mutate: func(doc map[string]any) { reality(doc, 0)["serverNames"] = []any{1} }, want: "realitySettings.serverNames[0] is not a string"},
		{name: "serverNames empty", mutate: func(doc map[string]any) { reality(doc, 0)["serverNames"] = []any{" "} }, want: "realitySettings.serverNames[0] is empty"},
		{name: "dest not string", mutate: func(doc map[string]any) { reality(doc, 0)["dest"] = 443 }, want: "realitySettings.dest is not a string"},
		{name: "dest mismatch", mutate: func(doc map[string]any) { reality(doc, 0)["dest"] = "other.example.net:443" }, want: "is not the managed destination"},
		{name: "companion dest differs", mutate: func(doc map[string]any) { reality(doc, 1)["dest"] = "example.com.:443" }, want: "dest \"example.com.:443\" does not mirror the managed listener"},
		{name: "privateKey empty", mutate: func(doc map[string]any) { reality(doc, 0)["privateKey"] = " " }, want: "realitySettings.privateKey is empty"},
		{name: "privateKey not string", mutate: func(doc map[string]any) { reality(doc, 0)["privateKey"] = 1 }, want: "realitySettings.privateKey is not a string"},
		{name: "privateKey invalid", mutate: func(doc map[string]any) { reality(doc, 0)["privateKey"] = "not-a-key" }, want: "not a valid REALITY private key"},
		{name: "shortIds not array", mutate: func(doc map[string]any) { reality(doc, 0)["shortIds"] = "aabb" }, want: "realitySettings.shortIds is not a JSON array"},
		{name: "shortIds empty array", mutate: func(doc map[string]any) { reality(doc, 0)["shortIds"] = []any{} }, want: "realitySettings.shortIds is empty"},
		{name: "shortIds non-string", mutate: func(doc map[string]any) { reality(doc, 0)["shortIds"] = []any{1} }, want: "realitySettings.shortIds[0] is not a string"},
		{name: "shortIds odd length", mutate: func(doc map[string]any) { reality(doc, 0)["shortIds"] = []any{"abc"} }, want: "even-length hex"},
		{name: "shortIds non-hex", mutate: func(doc map[string]any) { reality(doc, 0)["shortIds"] = []any{"zz"} }, want: "is not hexadecimal"},
		{name: "outbounds not array", mutate: func(doc map[string]any) { doc["outbounds"] = "x" }, want: "outbounds is not a JSON array"},
		{name: "outbounds null", mutate: func(doc map[string]any) { doc["outbounds"] = nil }, want: "outbounds is null, not a JSON array"},
		{name: "outbounds count", mutate: func(doc map[string]any) {
			doc["outbounds"] = append(doc["outbounds"].([]any), doc["outbounds"].([]any)[0])
		}, want: "outbounds has 2 entries"},
		{name: "outbound unknown field", mutate: func(doc map[string]any) {
			doc["outbounds"].([]any)[0].(map[string]any)["extra"] = 1
		}, want: "outbounds[0].extra " + unknown},
		{name: "outbound missing tag", mutate: func(doc map[string]any) { delete(doc["outbounds"].([]any)[0].(map[string]any), "tag") }, want: "outbounds[0].tag " + missing},
		{name: "outbound protocol wrong", mutate: func(doc map[string]any) { doc["outbounds"].([]any)[0].(map[string]any)["protocol"] = "blackhole" }, want: "freedom outbound"},
		{name: "outbound tag non-string", mutate: func(doc map[string]any) { doc["outbounds"].([]any)[0].(map[string]any)["tag"] = 1 }, want: "outbounds[0].tag is not a string"},
		{name: "companion port wrong", mutate: func(doc map[string]any) { inbound(doc, 1)["port"] = 54322 }, want: "inbounds[1].port 54322 is not the managed high-port companion"},
		{name: "companion uses alternate port beside default primary", mutate: func(doc map[string]any) { inbound(doc, 1)["port"] = alternateCompanionPort }, want: fmt.Sprintf("inbounds[1].port %d is not the managed high-port companion %d", alternateCompanionPort, managedCompanionPort)},
		{name: "primary equals companion port", mutate: func(doc map[string]any) { inbound(doc, 0)["port"] = managedCompanionPort }, want: fmt.Sprintf("inbounds[1].port %d duplicates the managed listener port %d", managedCompanionPort, managedCompanionPort)},
		{name: "primary equals legacy companion port", mutate: func(doc map[string]any) {
			inbound(doc, 0)["port"] = legacyManagedCompanionPort
			inbound(doc, 1)["port"] = legacyManagedCompanionPort
		}, want: fmt.Sprintf("inbounds[1].port %d duplicates the managed listener port %d", legacyManagedCompanionPort, legacyManagedCompanionPort)},
		{name: "companion sni differs", mutate: func(doc map[string]any) {
			reality(doc, 1)["serverNames"] = []any{"other.example.net"}
			reality(doc, 1)["dest"] = "other.example.net:443"
		}, want: "does not mirror the managed listener"},
		{name: "companion key differs", mutate: func(doc map[string]any) {
			otherKey, _, err := GenerateRealityKeypair()
			if err != nil {
				t.Fatalf("GenerateRealityKeypair: %v", err)
			}
			reality(doc, 1)["privateKey"] = otherKey
		}, want: "privateKey does not mirror the managed listener's key"},
		{name: "companion shortIds differ", mutate: func(doc map[string]any) {
			reality(doc, 1)["shortIds"] = []any{"aabb"}
		}, want: "shortIds does not mirror the managed listener's short IDs"},
		{name: "companion clients count differs", mutate: func(doc map[string]any) {
			settings(doc, 1)["clients"] = []any{}
		}, want: "settings.clients has 0 entries"},
		{name: "companion client id differs", mutate: func(doc map[string]any) {
			client0(doc, 1)["id"] = "22222222-2222-4333-8444-555555555555"
		}, want: "settings.clients[0].id does not mirror"},
	}

	parsed, err := parseManagedTemplate(base)
	if err != nil {
		t.Fatalf("parseManagedTemplate(valid base): %v", err)
	}
	if len(parsed.Inbounds) != 2 || parsed.Inbounds[1].Port != managedCompanionPort {
		t.Fatalf("valid managed template parsed as %+v", parsed)
	}

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			raw := row.raw
			if raw == nil {
				var doc map[string]any
				if err := json.Unmarshal(base, &doc); err != nil {
					t.Fatalf("unmarshal base: %v", err)
				}
				row.mutate(doc)
				raw, err = json.MarshalIndent(doc, "", "  ")
				if err != nil {
					t.Fatalf("marshal mutated fixture: %v", err)
				}
			}
			if _, err := parseManagedTemplate(raw); err == nil || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("parseManagedTemplate error = %v, want %q", err, row.want)
			}
		})
	}
}

// hostLocalPortRange reads this host's ephemeral local port range, the range
// the kernel assigns to ordinary outbound sockets.
func hostLocalPortRange() (int, int, error) {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0, fmt.Errorf("read /proc/sys/net/ipv4/ip_local_port_range: %w", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("unexpected local port range %q", strings.TrimSpace(string(raw)))
	}
	low, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, 0, fmt.Errorf("parse local port range low bound %q: %w", fields[0], err)
	}
	high, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, fmt.Errorf("parse local port range high bound %q: %w", fields[1], err)
	}
	return low, high, nil
}

// listenWithReusePort binds a wildcard TCP listener with the socket options
// Xray applies to every inbound: SO_REUSEADDR and SO_REUSEPORT.
func listenWithReusePort(address string) (net.Listener, error) {
	var lc net.ListenConfig
	lc.Control = func(_, _ string, conn syscall.RawConn) error {
		var sockErr error
		if err := conn.Control(func(fd uintptr) {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				sockErr = err
				return
			}
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}); err != nil {
			return err
		}
		return sockErr
	}
	return lc.Listen(context.Background(), "tcp4", address)
}

// TestManagedCompanionPortIsOutsideEphemeralPortRange is the regression for the
// intermittent hosted Lifecycle E2E VLESS fresh-install bind failure.
//
// The companion inbound is rendered on the deployment host, whose ordinary
// outbound sockets draw their local port from the kernel's ephemeral range
// (32768-60999 by default on Linux). When such a socket already holds the
// companion port, Xray's wildcard bind fails with "address already in use" even
// though it sets SO_REUSEADDR and SO_REUSEPORT, and the container exits before
// readiness. The managed companion port must lie outside that range; it was
// 54321, inside it.
func TestManagedCompanionPortIsOutsideEphemeralPortRange(t *testing.T) {
	const linuxDefaultEphemeralLow, linuxDefaultEphemeralHigh = 32768, 60999
	cases := []struct {
		name      string
		primary   int
		companion int
	}{
		{name: "default companion", primary: 443, companion: managedCompanionPort},
		{name: "alternate companion", primary: managedCompanionPort, companion: alternateCompanionPort},
	}
	hostLow, hostHigh := 0, 0
	if runtime.GOOS == "linux" {
		var err error
		hostLow, hostHigh, err = hostLocalPortRange()
		if err != nil {
			t.Fatalf("read host local port range: %v", err)
		}
	}
	key, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.companion <= 1024 {
				t.Fatalf("managed companion port %d is a privileged port", tc.companion)
			}
			if tc.companion >= linuxDefaultEphemeralLow && tc.companion <= linuxDefaultEphemeralHigh {
				t.Fatalf("managed companion port %d is inside the kernel's default ephemeral port range %d-%d; an ordinary host socket can own it and Xray's bind fails with address already in use", tc.companion, linuxDefaultEphemeralLow, linuxDefaultEphemeralHigh)
			}
			if runtime.GOOS == "linux" && tc.companion >= hostLow && tc.companion <= hostHigh {
				t.Fatalf("managed companion port %d is inside this host's ephemeral port range %d-%d", tc.companion, hostLow, hostHigh)
			}
			if tc.companion == tc.primary {
				t.Fatalf("managed companion port %d equals the primary port %d", tc.companion, tc.primary)
			}
			rendered, err := RenderXrayConfig(tc.primary, tc.companion, "example.com", managedRealityDestination("example.com"), key, []string{"0123456789abcdef"}, []XrayClient{})
			if err != nil {
				t.Fatalf("RenderXrayConfig: %v", err)
			}
			parsed, err := parseManagedTemplate(rendered)
			if err != nil {
				t.Fatalf("parseManagedTemplate: %v", err)
			}
			if parsed.Inbounds[0].Port != tc.primary || parsed.Inbounds[1].Port != tc.companion {
				t.Fatalf("rendered ports = %d, %d; want %d, %d", parsed.Inbounds[0].Port, parsed.Inbounds[1].Port, tc.primary, tc.companion)
			}
		})
	}
}

// TestFreshManagedPlanCompanionBindsBesideHostSocketOnLegacyPort drives the
// fresh-install plan path while an ordinary host listener holds the legacy
// companion port 54321 without SO_REUSEPORT - the state the deployment host
// produced when an outbound socket owned that ephemeral port. The plan's own
// companion port must still bind with Xray's socket options; on the previous
// managed port (54321) the same bind fails with EADDRINUSE.
func TestFreshManagedPlanCompanionBindsBesideHostSocketOnLegacyPort(t *testing.T) {
	legacyAddress := fmt.Sprintf("0.0.0.0:%d", legacyManagedCompanionPort)
	held, holdErr := net.Listen("tcp4", legacyAddress)
	holding := holdErr == nil
	if holding {
		t.Cleanup(func() { _ = held.Close() })
	} else if !errors.Is(holdErr, syscall.EADDRINUSE) && !errors.Is(holdErr, unix.EADDRINUSE) {
		t.Fatalf("occupy legacy companion port %d: %v", legacyManagedCompanionPort, holdErr)
	} else {
		t.Logf("legacy companion port %d is already owned by another host socket", legacyManagedCompanionPort)
	}

	plan, err := admitInstallPlan(existingInstallState{}, installRequest{port: 443, serverName: "example.com"}, nil)
	if err != nil {
		t.Fatalf("fresh install plan: %v", err)
	}
	parsed, err := parseManagedTemplate(plan.cfgBytes)
	if err != nil {
		t.Fatalf("parseManagedTemplate(fresh plan): %v", err)
	}
	companionPort := parsed.Inbounds[1].Port
	if companionPort != managedCompanionPort {
		t.Fatalf("fresh plan companion port = %d, want %d", companionPort, managedCompanionPort)
	}

	if holding {
		// The oracle: the same bind on the legacy port is refused while an
		// ordinary host socket holds it, so a regression to that port fails the
		// assertion below.
		refused, err := listenWithReusePort(legacyAddress)
		if err == nil {
			_ = refused.Close()
			t.Fatalf("legacy companion port %d accepted an Xray-style bind while an ordinary host socket held it; fixture does not reproduce the conflict", legacyManagedCompanionPort)
		}
	}

	bound, err := listenWithReusePort(fmt.Sprintf("0.0.0.0:%d", companionPort))
	if err != nil {
		t.Fatalf("companion port %d failed an Xray-style bind while the legacy port %d was held: %v", companionPort, legacyManagedCompanionPort, err)
	}
	_ = bound.Close()
}

// TestRetainedLegacyCompanionTemplateIsAcceptedAndMigrated proves a server
// installed by an earlier release stays updatable: its retained template is
// recognized, the next render rewrites the companion port to the current one
// while preserving the primary listener, key, short IDs and clients, and the
// migrated template then stays byte-identical on an unchanged reinstall.
func TestRetainedLegacyCompanionTemplateIsAcceptedAndMigrated(t *testing.T) {
	key, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	const clientID = "11111111-2222-4333-8444-555555555555"
	retained, err := RenderXrayConfig(
		443,
		legacyManagedCompanionPort,
		"example.com",
		managedRealityDestination("example.com"),
		key,
		[]string{"0123456789abcdef"},
		[]XrayClient{{ID: clientID, Email: "alice", Flow: "xtls-rprx-vision"}},
	)
	if err != nil {
		t.Fatalf("RenderXrayConfig(legacy companion): %v", err)
	}
	if _, err := parseManagedTemplate(retained); err != nil {
		t.Fatalf("retained legacy companion template was not recognized: %v", err)
	}

	plan, err := admitInstallPlan(existingInstallState{exists: true, raw: retained}, installRequest{}, nil)
	if err != nil {
		t.Fatalf("admit retained legacy companion template: %v", err)
	}
	if bytes.Equal(plan.cfgBytes, retained) {
		t.Fatal("retained legacy companion template was not migrated to the current companion port")
	}
	parsed, err := parseManagedTemplate(plan.cfgBytes)
	if err != nil {
		t.Fatalf("parseManagedTemplate(migrated plan): %v", err)
	}
	if parsed.Inbounds[0].Port != 443 || parsed.Inbounds[1].Port != managedCompanionPort {
		t.Fatalf("migrated inbound ports = %d, %d; want 443, %d", parsed.Inbounds[0].Port, parsed.Inbounds[1].Port, managedCompanionPort)
	}
	reality := parsed.Inbounds[0].StreamSettings.RealitySettings
	if reality.PrivateKey != key {
		t.Fatal("migration changed the REALITY private key")
	}
	if !equalStringSlices(reality.ShortIDs, []string{"0123456789abcdef"}) {
		t.Fatalf("migration changed the short IDs: %v", reality.ShortIDs)
	}
	if len(parsed.Inbounds[0].Settings.Clients) != 1 || parsed.Inbounds[0].Settings.Clients[0].ID != clientID {
		t.Fatalf("migration changed the clients: %+v", parsed.Inbounds[0].Settings.Clients)
	}

	again, err := admitInstallPlan(existingInstallState{exists: true, raw: plan.cfgBytes}, installRequest{}, nil)
	if err != nil {
		t.Fatalf("admit migrated template: %v", err)
	}
	if !bytes.Equal(again.cfgBytes, plan.cfgBytes) {
		t.Fatal("migrated template was rewritten on an unchanged reinstall")
	}
}

// retainedPrimaryTemplate renders a complete managed template an earlier
// release could have persisted for primary beside companion, with a synthetic
// key, short ID and one enrolled client.
func retainedPrimaryTemplate(t *testing.T, primary, companion int) (raw []byte, key, clientID string) {
	t.Helper()
	var err error
	key, _, err = GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	clientID = "11111111-2222-4333-8444-555555555555"
	raw, err = RenderXrayConfig(
		primary,
		companion,
		"example.com",
		managedRealityDestination("example.com"),
		key,
		[]string{"0123456789abcdef"},
		[]XrayClient{{ID: clientID, Email: "alice", Flow: "xtls-rprx-vision"}},
	)
	if err != nil {
		t.Fatalf("RenderXrayConfig(%d, %d): %v", primary, companion, err)
	}
	return raw, key, clientID
}

// TestRetainedPrimaryOnDefaultCompanionPortIsRepairedWithoutRotation covers a
// previously supported installation whose editable VLESS primary port is
// 24443 with the legacy companion 54321: ordinary repair must be admitted,
// keep the primary and REALITY identity, move only the companion to a distinct
// safe port, and be byte-stable on a second unchanged repair.
func TestRetainedPrimaryOnDefaultCompanionPortIsRepairedWithoutRotation(t *testing.T) {
	retained, key, clientID := retainedPrimaryTemplate(t, managedCompanionPort, legacyManagedCompanionPort)
	if _, err := parseManagedTemplate(retained); err != nil {
		t.Fatalf("retained primary %d with legacy companion %d was not recognized: %v", managedCompanionPort, legacyManagedCompanionPort, err)
	}

	plan, err := admitInstallPlan(existingInstallState{exists: true, raw: retained}, installRequest{}, nil)
	if err != nil {
		t.Fatalf("repair retained primary %d with legacy companion %d: %v", managedCompanionPort, legacyManagedCompanionPort, err)
	}
	parsed, err := parseManagedTemplate(plan.cfgBytes)
	if err != nil {
		t.Fatalf("parseManagedTemplate(repair plan): %v", err)
	}
	if parsed.Inbounds[0].Port != managedCompanionPort {
		t.Fatalf("repair moved the primary port: got %d, want %d", parsed.Inbounds[0].Port, managedCompanionPort)
	}
	if plan.portPrimary != managedCompanionPort {
		t.Fatalf("repair plan primary port = %d, want %d", plan.portPrimary, managedCompanionPort)
	}
	if parsed.Inbounds[1].Port != alternateCompanionPort {
		t.Fatalf("repair companion port = %d, want distinct safe port %d", parsed.Inbounds[1].Port, alternateCompanionPort)
	}
	reality := parsed.Inbounds[0].StreamSettings.RealitySettings
	if reality.PrivateKey != key {
		t.Fatal("repair rotated the REALITY private key")
	}
	if !equalStringSlices(reality.ShortIDs, []string{"0123456789abcdef"}) {
		t.Fatalf("repair changed the short IDs: %v", reality.ShortIDs)
	}
	clients := parsed.Inbounds[0].Settings.Clients
	if len(clients) != 1 || clients[0].ID != clientID || clients[0].Email != "alice" || clients[0].Flow != "xtls-rprx-vision" {
		t.Fatalf("repair changed the clients: %+v", clients)
	}

	again, err := admitInstallPlan(existingInstallState{exists: true, raw: plan.cfgBytes}, installRequest{}, nil)
	if err != nil {
		t.Fatalf("admit repaired template: %v", err)
	}
	if !bytes.Equal(again.cfgBytes, plan.cfgBytes) {
		t.Fatal("repaired template was rewritten on a second unchanged repair")
	}
}

// TestRetainedPrimaryOnDefaultCompanionPortRetargets proves an explicit
// retarget of the retained 24443/54321 installation reaches planning and
// renders the requested primary beside the default companion port.
func TestRetainedPrimaryOnDefaultCompanionPortRetargets(t *testing.T) {
	retained, key, clientID := retainedPrimaryTemplate(t, managedCompanionPort, legacyManagedCompanionPort)
	req := installRequest{port: 8443, hasPort: true}
	plan, err := admitInstallPlan(existingInstallState{exists: true, raw: retained}, req, nil)
	if err != nil {
		t.Fatalf("retarget retained primary %d with legacy companion %d to 8443: %v", managedCompanionPort, legacyManagedCompanionPort, err)
	}
	parsed, err := parseManagedTemplate(plan.cfgBytes)
	if err != nil {
		t.Fatalf("parseManagedTemplate(retarget plan): %v", err)
	}
	if parsed.Inbounds[0].Port != 8443 || plan.portPrimary != 8443 {
		t.Fatalf("retarget primary = %d, plan.portPrimary = %d; want 8443", parsed.Inbounds[0].Port, plan.portPrimary)
	}
	if parsed.Inbounds[1].Port != managedCompanionPort {
		t.Fatalf("retarget companion = %d, want %d", parsed.Inbounds[1].Port, managedCompanionPort)
	}
	reality := parsed.Inbounds[0].StreamSettings.RealitySettings
	if reality.PrivateKey != key {
		t.Fatal("retarget rotated the REALITY private key")
	}
	if !equalStringSlices(reality.ShortIDs, []string{"0123456789abcdef"}) {
		t.Fatalf("retarget changed the short IDs: %v", reality.ShortIDs)
	}
	if len(parsed.Inbounds[0].Settings.Clients) != 1 || parsed.Inbounds[0].Settings.Clients[0].ID != clientID {
		t.Fatalf("retarget changed the clients: %+v", parsed.Inbounds[0].Settings.Clients)
	}

	again, err := admitInstallPlan(existingInstallState{exists: true, raw: plan.cfgBytes}, req, nil)
	if err != nil {
		t.Fatalf("repeat retarget on retargeted template: %v", err)
	}
	if !bytes.Equal(again.cfgBytes, plan.cfgBytes) {
		t.Fatal("retargeted template was rewritten on a repeated unchanged retarget")
	}
}

// TestFreshManagedPlanOnDefaultCompanionPortUsesDistinctSafeCompanion proves a
// fresh install whose requested primary is 24443 gets the alternate safe
// companion port and stays byte-stable once admitted as the retained template.
func TestFreshManagedPlanOnDefaultCompanionPortUsesDistinctSafeCompanion(t *testing.T) {
	plan, err := admitInstallPlan(existingInstallState{}, installRequest{port: managedCompanionPort}, nil)
	if err != nil {
		t.Fatalf("fresh install plan on primary %d: %v", managedCompanionPort, err)
	}
	parsed, err := parseManagedTemplate(plan.cfgBytes)
	if err != nil {
		t.Fatalf("parseManagedTemplate(fresh plan): %v", err)
	}
	if parsed.Inbounds[0].Port != managedCompanionPort {
		t.Fatalf("fresh plan primary port = %d, want %d", parsed.Inbounds[0].Port, managedCompanionPort)
	}
	if parsed.Inbounds[1].Port != alternateCompanionPort {
		t.Fatalf("fresh plan companion port = %d, want %d", parsed.Inbounds[1].Port, alternateCompanionPort)
	}
	if parsed.Inbounds[1].Port >= 32768 && parsed.Inbounds[1].Port <= 60999 {
		t.Fatalf("fresh plan companion port %d is inside the default ephemeral range", parsed.Inbounds[1].Port)
	}

	again, err := admitInstallPlan(existingInstallState{exists: true, raw: plan.cfgBytes}, installRequest{}, nil)
	if err != nil {
		t.Fatalf("admit fresh plan as retained template: %v", err)
	}
	if !bytes.Equal(again.cfgBytes, plan.cfgBytes) {
		t.Fatal("fresh plan on primary 24443 was rewritten on an unchanged repair")
	}
}

// TestRetainedPrimaryOnDefaultCompanionPortWithAlternateCompanionIsUnchanged
// proves a template already carrying the alternate safe companion is kept
// byte-identical on repair.
func TestRetainedPrimaryOnDefaultCompanionPortWithAlternateCompanionIsUnchanged(t *testing.T) {
	retained, _, _ := retainedPrimaryTemplate(t, managedCompanionPort, alternateCompanionPort)
	if _, err := parseManagedTemplate(retained); err != nil {
		t.Fatalf("retained primary %d with alternate companion %d was not recognized: %v", managedCompanionPort, alternateCompanionPort, err)
	}
	plan, err := admitInstallPlan(existingInstallState{exists: true, raw: retained}, installRequest{}, nil)
	if err != nil {
		t.Fatalf("repair retained primary %d with alternate companion %d: %v", managedCompanionPort, alternateCompanionPort, err)
	}
	if !bytes.Equal(plan.cfgBytes, retained) {
		t.Fatal("retained template with distinct safe ports was rewritten on repair")
	}
}

// TestRetainedManagedTemplateWithEqualListenerPortsIsRefused keeps the genuine
// conflicting pair refused before any planning: an equal primary and companion
// port is not a managed template and no explicit retarget can admit it.
func TestRetainedManagedTemplateWithEqualListenerPortsIsRefused(t *testing.T) {
	retained, _, _ := retainedPrimaryTemplate(t, managedCompanionPort, managedCompanionPort)
	if _, err := parseManagedTemplate(retained); err == nil || !strings.Contains(err.Error(), "duplicates the managed listener port") {
		t.Fatalf("parseManagedTemplate(equal ports) error = %v, want duplicate-port refusal", err)
	}
	_, err := admitInstallPlan(existingInstallState{exists: true, raw: retained}, installRequest{port: 8443, hasPort: true}, nil)
	if !errors.Is(err, ErrTargetRevalidation) {
		t.Fatalf("admitInstallPlan(equal ports) error = %v, want ErrTargetRevalidation refusal", err)
	}
}
