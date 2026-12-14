package mtproxyl

import (
	"errors"
	"strings"
	"testing"
)

// serviceWrittenSettings is a settings document shaped like the one MTProxyL's own
// save_settings writes: the same comment lines, the same key order, every value
// single-quoted and every line newline-terminated. It is a control for both the
// key allowlist and the value rules, because a refusal here would mean the panel
// rejects the file the service maintains itself.
const serviceWrittenSettings = `# MTProxyL — настройки v${VERSION}
# Создано: $(date -u '+%Y-%m-%d %H:%M:%S UTC')
# НЕ РЕДАКТИРУЙТЕ ВРУЧНУЮ — используйте 'mtproxyl' для изменения

# Режим работы: manager (владеет своим telemt) | reanimator (чинит чужой)
MTPROXYL_MODE='manager'

# Движок менеджера: docker | binary; прокси: telemt | mtdd
ENGINE_BACKEND='binary'
ENGINE_KIND='telemt'
ENGINE_VERSION=''
ENGINE_CUSTOM_URL=''
ENGINE_CUSTOM_SHA256=''
ENGINE_SERVICE_NAMING=''
ENGINE_SERVICE_NAME=''
MTDD_SERVICE_NAME=''

# Конфигурация прокси
PROXY_MODE='mtproto'
PROXY_PORT='443'
PROXY_BIND_IP=''
PROXY_METRICS_PORT='9090'
PROXY_API_PORT='9091'
PROXY_DOMAIN='proxy.example.com'
PROXY_CONCURRENCY='8192'
PROXY_CPUS=''
PROXY_MEMORY=''
CUSTOM_IP=''
SERVER_IPS=''
FAKE_CERT_LEN='2048'
PROXY_PROTOCOL=''
PROXY_PROTOCOL_TRUSTED_CIDRS=''

# Рекламная метка (от @MTProxyBot)
AD_TAG=''

# Гео-блокировка
GEOBLOCK_MODE=''
BLOCKLIST_COUNTRIES=''

# Маскировка трафика
MASKING_ENABLED=''
MASKING_HOST=''
MASKING_PORT='443'
MASKING_RELAY_MAX_BYTES=''
UNKNOWN_SNI_ACTION='reject_handshake'

# Пользовательские URL инфраструктуры Telegram
PROXY_SECRET_URL=''
PROXY_CONFIG_V4_URL=''
PROXY_CONFIG_V6_URL=''

# Автообновление

# Автоматическая ротация секретов
TOOLS_ONLY=''
DC_THRESHOLD=''
DC_RESTART_ENABLED=''
DC_RESTART_THRESHOLD=''
DC_RESTART_COOLDOWN=''
IP_HISTORY_LIMIT=''
IP_HISTORY_INTERVAL=''
BACKUP_RETENTION_DAYS=''

# Доступность из России
AVAILABILITY_ENABLED=''
AVAILABILITY_INTERVAL=''
AVAILABILITY_PROBES=''
AVAILABILITY_THRESHOLD=''
AVAILABILITY_HISTORY_LIMIT=''
AVAILABILITY_HOST=''
AVAILABILITY_PORT=''
AVAILABILITY_SNI=''

# Маршрут до Telegram через WARP
WARP_ENABLED=''
WARP_WATCHDOG_ENABLED=''
WARP_MODE=''
WARP_PROTO=''
WARP_LOCATION=''
WARP_ENDPOINT=''
WARP_EXCLUDE=''
WARP_SOCKS_PORT=''
WARP_REDIR_PORT=''
WARP_MTU=''
WARP_FWMARK=''
WARP_DISABLED_UPSTREAMS=''

# VLESS
VLESS_ENABLED=''
VLESS_PORT=''
VLESS_ACTIVE=''
VLESS_DISABLED_UPSTREAMS=''
VLESS_WATCHDOG_ENABLED=''
VLESS_ME_DISABLED=''
VLESS_HWID=''
VLESS_HWID_ENABLED=''
VLESS_SUB_UA=''

# Selfmask
SELFMASK_ENABLED=''
SELFMASK_DOMAIN=''
SELFMASK_SITE_SOURCE=''
SELFMASK_SITE_DIR=''
SELFMASK_NGINX_BACKEND_PORT=''
SELFMASK_CERT_EMAIL=''
SELFMASK_NGINX_SITE_NAME=''
SELFMASK_AUTO_RENEW=''
SELFMASK_TLS_PROTOCOLS=''
SELFMASK_CERT_MODE=''

# WEB Proxy
WEB_ENABLED='false'
MTDD_WEB_DIRECT=''
MTDD_OWN_TLS=''
WEB_MTDD_RTC=''
WEB_MTDD_HTTP2=''
WEB_FRONTEND='nginx'
WEB_LAYOUT='shared'
WEB_PUBLIC_PORT='443'
WEB_DOMAIN=''
WEB_HOSTS=''
WEB_CARRIER='websocket'
WEB_CARRIERS=''
WEB_TARGET_ENABLED=''
WEB_TARGET_PORT=''
WEB_TARGET_PREV_SAVED=''
WEB_TARGET_PREV_PUBLIC_PORT=''
WEB_TARGET_PREV_PP_CIDRS=''
WEB_SECRET_MODE='dd'
WEB_LISTEN_ADDR=''
WEB_LISTEN_PORT='15080'
WEB_TRUSTED_PROXY_CIDRS=''
WEB_TLS_PORT='15444'
WEB_MTPROXY_PORT='15443'
WEB_HAPROXY_CERT=''
WEB_DECOY_MODE='empty'
WEB_DECOY_DIR=''
WEB_DECOY_UPSTREAM=''
WEB_DECOY_RESOLVE=''
WEB_DEBUG=''
WEB_DEBUG_SIDEBAND=''
WEB_DNS_CHECK=''
WEB_BASE_PATH=''
WEB_FP_SEED=''
WEB_ONLY_PREV_NFT=''
WEB_ONLY_PREV_ZAPRET2=''

# Режим супер эксперта
SUPEREXPERT_ENABLED=''

# Пользовательский конфиг nginx
NGINX_CUSTOM_ENABLED=''
FRONT_SERVER=''
API_ENABLED=''
API_LISTEN=''
API_ALLOW=''
API_TLS=''
HTTPS_HSTS_ENABLED=''
HTTPS_PERMISSIONS_ENABLED=''
NGINX_ACCESS_LOG=''

# Порты, запомненные за режимами
PORT_PROFILE_MANAGER=''
PORT_PROFILE_REANIMATOR=''

# Блокировка IP адресов
IPBLOCK_ENABLED=''
IPBLOCK_ACTION=''
IPBLOCK_LIST=''
IPBLOCK_LIST6=''
`

// refusalOf validates text and returns the refusal it must produce.
func refusalOf(t *testing.T, text string) *SettingsRefusal {
	t.Helper()
	err := ValidateSettingsText(text)
	if err == nil {
		t.Fatalf("settings were accepted although MTProxyL would not apply them as written: %q", text)
	}
	var refusal *SettingsRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("refusal has type %T, want *SettingsRefusal", err)
	}
	if !errors.Is(err, ErrSettingsNotAppliable) {
		t.Fatalf("refusal does not match ErrSettingsNotAppliable: %v", err)
	}
	return refusal
}

// problemAt returns the first problem recorded against a line.
func problemAt(refusal *SettingsRefusal, line int) (SettingsProblem, bool) {
	for _, problem := range refusal.Problems {
		if problem.Line == line {
			return problem, true
		}
	}
	return SettingsProblem{}, false
}

// TestSettingsAcceptsDocumentsTheLoaderApplies pins the two controls: the document
// MTProxyL writes itself, and an MTProto-only document with no WEB settings.
func TestSettingsAcceptsDocumentsTheLoaderApplies(t *testing.T) {
	documents := map[string]string{
		"service written document": serviceWrittenSettings,
		"mtproto only document":    "PROXY_MODE='mtproto'\nPROXY_PORT='443'\nPROXY_DOMAIN='proxy.example.com'\n",
		"no settings at all":       "",
		"comments and blank lines": "# nothing configured yet\n\n#PROXY_PORT='8443'\n",
		"unterminated final comment": "PROXY_PORT='443'\n" +
			"# this comment is never read, and it carries no setting",
		"empty unquoted value":    "PROXY_DOMAIN=\n",
		"leading zeros in a port": "PROXY_PORT='0080'\n",
		"valid web mode":          "PROXY_MODE='web'\nWEB_ENABLED='true'\nWEB_CARRIERS='https,websocket'\n",
		"engine carrier set":      "WEB_CARRIERS='websocket,https,webrtc'\n",
		"empty carrier list":      "WEB_CARRIERS=''\n",
		"plain secret mode":       "WEB_SECRET_MODE='plain'\n",
		"bound address":           "PROXY_BIND_IP='10.0.0.5'\n",
		"octal bound address":     "PROXY_BIND_IP='010.0.0.1'\n",
		// The loader reads an octet with the shell's test builtin, which is
		// decimal, so 08 is the number 8 and this address is kept.
		"leading zero octet": "PROXY_BIND_IP='08.0.0.1'\n",
		// A value that opens a quote without closing it at the end of the line
		// is read by the unquoted pattern, quotes included.
		"value that opens a quote inside": "PROXY_DOMAIN='a''b'\n",
		"empty bound address":             "PROXY_BIND_IP=''\n",
		"minimum cert length":             "FAKE_CERT_LEN='512'\n",
		// MTProxyL's own rewrite emits every WEB setting whatever the transport
		// is, so a WEB setting beside an MTProto-only mode is a state the service
		// creates itself. Refusing one would refuse the file the service wrote.
		"web settings beside an mtproto transport": "PROXY_MODE='mtproto'\nWEB_ENABLED='false'\n" +
			"WEB_DOMAIN=''\nWEB_CARRIER='websocket'\nWEB_CARRIERS=''\nWEB_SECRET_MODE='dd'\nWEB_LAYOUT='shared'\n",
	}
	for name, text := range documents {
		t.Run(name, func(t *testing.T) {
			if err := ValidateSettingsText(text); err != nil {
				t.Fatalf("a document MTProxyL applies was refused: %v", err)
			}
		})
	}
}

// TestSettingsRefusesLinesTheLoaderCannotRead covers the syntax class: a line the
// loader's patterns reject is skipped and its setting silently keeps its default.
func TestSettingsRefusesLinesTheLoaderCannotRead(t *testing.T) {
	cases := []struct {
		name string
		text string
		line int
		key  string
		says string
	}{
		{
			name: "inline comment after an unquoted value",
			text: "PROXY_MODE='mtproto'\nPROXY_PORT=8443 # moved off 443\n",
			line: 2, key: "PROXY_PORT",
			says: "whole line starting with #",
		},
		{
			name: "inline comment after a quoted value",
			text: "PROXY_DOMAIN='example.com' # public name\n",
			line: 1, key: "PROXY_DOMAIN",
			says: "whole line starting with #",
		},
		{
			name: "trailing spaces after a closing quote",
			text: "PROXY_MODE='web'  \n",
			line: 1, key: "PROXY_MODE",
			says: "closing quote is the last character",
		},
		{
			name: "unterminated final line",
			text: "PROXY_MODE='mtproto'\nPROXY_PORT='8443'",
			line: 2, key: "PROXY_PORT",
			says: "never reads a last line without one",
		},
		{
			name: "indented assignment",
			text: "  PROXY_PORT=8443\n",
			line: 1, key: "PROXY_PORT",
			says: "starts in the first column",
		},
		{
			name: "windows line endings",
			text: "PROXY_PORT='443'\r\nPROXY_MODE='mtproto'\r\n",
			line: 1, key: "PROXY_PORT",
			says: "Windows line endings",
		},
		{
			name: "unquoted value containing a space",
			text: "MASKING_HOST=example.com 443\n",
			line: 1, key: "MASKING_HOST",
			says: "no whitespace",
		},
		{
			name: "lower case key",
			text: "proxy_port=443\n",
			line: 1, key: "",
			says: "upper case letters",
		},
		{
			name: "free text",
			text: "this is not a settings file\n",
			line: 1, key: "",
			says: `NAME='value'`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problem, found := problemAt(refusalOf(t, tc.text), tc.line)
			if !found {
				t.Fatalf("refusal does not name line %d", tc.line)
			}
			if problem.Key != tc.key {
				t.Fatalf("problem names setting %q, want %q (%s)", problem.Key, tc.key, problem.Reason)
			}
			if !strings.Contains(problem.Reason, tc.says) {
				t.Fatalf("reason %q does not explain %q", problem.Reason, tc.says)
			}
		})
	}
}

// TestSettingsRefusesUnknownAndDuplicateKeys covers the two classes where the line
// parses but its setting never takes effect.
func TestSettingsRefusesUnknownAndDuplicateKeys(t *testing.T) {
	t.Run("unknown key", func(t *testing.T) {
		problem, found := problemAt(refusalOf(t, "PROXY_TELEMETRY='1'\n"), 1)
		if !found || problem.Key != "PROXY_TELEMETRY" {
			t.Fatalf("refusal does not name the unknown setting: %+v", problem)
		}
		if !strings.Contains(problem.Reason, "has no such setting") {
			t.Fatalf("reason %q does not say the setting is unknown", problem.Reason)
		}
	})

	t.Run("duplicate key", func(t *testing.T) {
		text := "PROXY_PORT='443'\nPROXY_MODE='mtproto'\nPROXY_PORT='8443'\n"
		problem, found := problemAt(refusalOf(t, text), 3)
		if !found || problem.Key != "PROXY_PORT" {
			t.Fatalf("refusal does not name the repeated setting: %+v", problem)
		}
		if !strings.Contains(problem.Reason, "line 1") {
			t.Fatalf("reason %q does not name the ignored earlier line", problem.Reason)
		}
	})
}

// TestSettingsRefusesValuesTheLoaderReplaces covers the normalisation class: the
// line is read, and the service substitutes a different value without an error.
func TestSettingsRefusesValuesTheLoaderReplaces(t *testing.T) {
	cases := []struct {
		name string
		text string
		key  string
		// says is the value the refusal must say the service would use instead.
		says string
	}{
		{"port above range", "PROXY_PORT='70000'\n", "PROXY_PORT", "uses 443"},
		{"port not a number", "PROXY_PORT='https'\n", "PROXY_PORT", "uses 443"},
		{"port zero", "PROXY_PORT='0'\n", "PROXY_PORT", "uses 443"},
		{"metrics port out of range", "PROXY_METRICS_PORT='99999999'\n", "PROXY_METRICS_PORT", "uses 9090"},
		{"api port empty", "PROXY_API_PORT=\n", "PROXY_API_PORT", "uses 9091"},
		{"masking port not a number", "MASKING_PORT='on'\n", "MASKING_PORT", "uses 443"},
		{"public port out of range", "WEB_PUBLIC_PORT='0'\n", "WEB_PUBLIC_PORT", "uses 443"},
		{"listen port out of range", "WEB_LISTEN_PORT='99999'\n", "WEB_LISTEN_PORT", "uses 15080"},
		{"tls port not a number", "WEB_TLS_PORT='tls'\n", "WEB_TLS_PORT", "uses 15444"},
		{"mtproxy port out of range", "WEB_MTPROXY_PORT='-1'\n", "WEB_MTPROXY_PORT", "uses 15443"},
		{"unknown transport mode", "PROXY_MODE='bridge'\n", "PROXY_MODE", `uses "mtproto"`},
		{"unknown sni action", "UNKNOWN_SNI_ACTION='allow'\n", "UNKNOWN_SNI_ACTION", `uses "reject_handshake"`},
		{"unsupported carrier", "WEB_CARRIER='quic'\n", "WEB_CARRIER", `uses "websocket"`},
		{"unsupported carrier list", "WEB_CARRIERS='quic,websocket'\n", "WEB_CARRIERS", "clears it to an empty list"},
		{"carrier list too long for the engine set", "WEB_CARRIERS='websocket,https,webrtc,extra'\n", "WEB_CARRIERS", "clears it to an empty list"},
		{"base path without a leading segment", "WEB_BASE_PATH='/panel'\n", "WEB_BASE_PATH", "uses an empty base path"},
		{"base path with a space", "WEB_BASE_PATH='panel base'\n", "WEB_BASE_PATH", "uses an empty base path"},
		{"secret mode ee", "WEB_SECRET_MODE='ee'\n", "WEB_SECRET_MODE", `uses "dd"`},
		{"secret mode empty", "WEB_SECRET_MODE=''\n", "WEB_SECRET_MODE", `uses "dd"`},
		{"unknown layout", "WEB_LAYOUT='columns'\n", "WEB_LAYOUT", `uses "shared"`},
		{"unknown frontend", "WEB_FRONTEND='traefik'\n", "WEB_FRONTEND", `uses "nginx"`},
		{"unknown decoy mode", "WEB_DECOY_MODE='page'\n", "WEB_DECOY_MODE", `uses "empty"`},
		{"cert length below minimum", "FAKE_CERT_LEN='64'\n", "FAKE_CERT_LEN", "uses 2048"},
		{"cert length not a number", "FAKE_CERT_LEN='big'\n", "FAKE_CERT_LEN", "uses 2048"},
		{"concurrency not a number", "PROXY_CONCURRENCY='lots'\n", "PROXY_CONCURRENCY", "uses 8192"},
		{"unknown panel mode", "MTPROXYL_MODE='worker'\n", "MTPROXYL_MODE", `uses "manager"`},
		{"unknown engine backend", "ENGINE_BACKEND='snap'\n", "ENGINE_BACKEND", `uses "binary"`},
		{"unknown engine kind", "ENGINE_KIND='nginx'\n", "ENGINE_KIND", `uses "telemt"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problem, found := problemAt(refusalOf(t, tc.text), 1)
			if !found || problem.Key != tc.key {
				t.Fatalf("refusal does not name %s: %+v", tc.key, problem)
			}
			if !strings.Contains(problem.Reason, tc.says) {
				t.Fatalf("reason %q does not say what the service would use (%q)", problem.Reason, tc.says)
			}
		})
	}
}

// TestSettingsRefusesTransportContradictions covers the pairs the loader resolves
// by discarding one of the two written values.
func TestSettingsRefusesTransportContradictions(t *testing.T) {
	cases := []struct {
		name string
		text string
		line int
		says string
	}{
		{
			name: "mtproto mode with web enabled",
			text: "PROXY_MODE='mtproto'\nWEB_ENABLED='true'\n",
			line: 2, says: `sets WEB_ENABLED to "false"`,
		},
		{
			name: "web mode with web disabled",
			text: "PROXY_MODE='web'\nWEB_ENABLED='false'\n",
			line: 2, says: `sets WEB_ENABLED to "true"`,
		},
		{
			name: "combined mode with web disabled",
			text: "PROXY_MODE='combined'\nWEB_ENABLED='false'\n",
			line: 2, says: `sets WEB_ENABLED to "true"`,
		},
		{
			name: "web enabled spelled as yes",
			text: "WEB_ENABLED='yes'\n",
			line: 1, says: `runs with "false"`,
		},
		{
			name: "web enabled in upper case",
			text: "PROXY_MODE='mtproto'\nWEB_ENABLED='TRUE'\n",
			line: 2, says: `runs with "false"`,
		},
		{
			name: "unknown mode names the derived mode",
			text: "WEB_ENABLED='true'\nPROXY_MODE='gateway'\n",
			line: 2, says: `uses "combined"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problem, found := problemAt(refusalOf(t, tc.text), tc.line)
			if !found {
				t.Fatalf("refusal does not name line %d", tc.line)
			}
			if !strings.Contains(problem.Reason, tc.says) {
				t.Fatalf("reason %q does not say %q", problem.Reason, tc.says)
			}
		})
	}
}

// TestSettingsRefusesBindAddressThatStopsTheService covers the one value the loader
// answers with an error rather than a substitution.
func TestSettingsRefusesBindAddressThatStopsTheService(t *testing.T) {
	for _, address := range []string{"0.0.0.0", "1.2.3", "1.2.3.256", "1.2.3.4.5", "2001:db8::1", "localhost"} {
		t.Run(address, func(t *testing.T) {
			problem, found := problemAt(refusalOf(t, "PROXY_BIND_IP='"+address+"'\n"), 1)
			if !found || problem.Key != "PROXY_BIND_IP" {
				t.Fatalf("refusal does not name PROXY_BIND_IP: %+v", problem)
			}
			if !strings.Contains(problem.Reason, "refuses to start") {
				t.Fatalf("reason %q does not say the service would not start", problem.Reason)
			}
		})
	}
}

// TestSettingsRefusalMessageNamesLineKeyAndReason pins the operator-facing shape of
// a refusal, which is the only thing the editor shows.
func TestSettingsRefusalMessageNamesLineKeyAndReason(t *testing.T) {
	err := ValidateSettingsText("PROXY_PORT='443'\nPROXY_TELEMETRY='1'\n")
	if err == nil {
		t.Fatal("unknown setting was accepted")
	}
	message := err.Error()
	for _, want := range []string{
		"nothing was saved",
		"line 2",
		"PROXY_TELEMETRY",
		"MTProxyL has no such setting",
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("refusal %q does not carry %q", message, want)
		}
	}
	if strings.Contains(message, "PROXY_PORT") {
		t.Fatalf("refusal names a line that is fine: %q", message)
	}
}

// TestSettingsRefusalReportsRemainingProblems proves a document wrong everywhere
// still produces a bounded message that says how much was left out.
func TestSettingsRefusalReportsRemainingProblems(t *testing.T) {
	var text strings.Builder
	for index := 0; index < 12; index++ {
		text.WriteString("UNKNOWN_SETTING_" + string(rune('A'+index)) + "='1'\n")
	}
	err := ValidateSettingsText(text.String())
	if err == nil {
		t.Fatal("document of unknown settings was accepted")
	}
	if !strings.Contains(err.Error(), "and 4 more") {
		t.Fatalf("refusal %q does not report the problems beyond the limit", err.Error())
	}
	if strings.Count(err.Error(), "line ") != settingsRefusalProblemLimit {
		t.Fatalf("refusal %q reports a different number of problems than its limit", err.Error())
	}
}
