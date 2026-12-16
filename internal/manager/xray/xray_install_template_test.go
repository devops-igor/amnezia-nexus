package xray

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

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
		{name: "primary uses companion port", mutate: func(doc map[string]any) { inbound(doc, 0)["port"] = managedCompanionPort }, want: "inbounds[0].port 54321 is the managed high-port companion port"},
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
