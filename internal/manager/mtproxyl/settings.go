package mtproxyl

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The panel's editor treats MTProxyL's settings file as free text, but MTProxyL
// does not read it that way. Its shell loader applies the assignments it
// recognizes and silently substitutes a default for everything else, so a save
// can report success while the service keeps running settings nobody wrote. The
// checks below reproduce that loader at the points where a difference is
// observable, and they run before any byte reaches the host.
//
// Grammar, from MTProxyL's lib/settings.sh (load_settings): blank lines and
// lines whose first non-space character is `#` are skipped; every other line
// must be NAME='value', NAME="value" or NAME=value with no whitespace anywhere in
// the value; and the final line of the file is read only when the file ends with
// a newline, because the loader's read loop stops on a partial last line.
//
// Values, from the same function: each recognized setting has a validity test and
// a fallback, and a value that fails the test is replaced by the fallback without
// any error. settingsValueRules holds the ones whose fallback differs from the
// value an operator could plausibly have meant to write; the plain boolean
// settings are not listed because their fallback is the same normal form of the
// value they already carry, except PROXY_PROTOCOL whose only kept spellings are
// true and false and whose other spellings, an empty one included, become false.

// ErrSettingsNotAppliable identifies a settings document MTProxyL would not apply
// as written. A caller reports the refusal; it never retries it, because no
// retry changes what the file says.
var ErrSettingsNotAppliable = errors.New("settings cannot be applied by MTProxyL")

// SettingsProblem is one line of a submitted settings document that MTProxyL
// would ignore, drop or replace.
type SettingsProblem struct {
	// Line is the 1-based line number the problem was found on.
	Line int
	// Key is the setting the line assigns, empty when the line carries no
	// assignment MTProxyL recognizes.
	Key string
	// Reason says, in operator words, what the service would do instead.
	Reason string
}

// String renders the problem as `line 4: PROXY_PORT: <reason>` so a refusal can
// name the line, the setting and the reason together.
func (p SettingsProblem) String() string {
	if p.Key == "" {
		return fmt.Sprintf("line %d: %s", p.Line, p.Reason)
	}
	return fmt.Sprintf("line %d: %s: %s", p.Line, p.Key, p.Reason)
}

// settingsRefusalLead is the fixed first sentence of a refusal. It states the
// outcome the operator most needs: nothing was saved.
const settingsRefusalLead = "MTProxyL would not apply this file as written, so nothing was saved"

// settingsRefusalProblemLimit bounds how many problems one refusal reports, so a
// document that is wrong everywhere still produces a message a person can read.
const settingsRefusalProblemLimit = 8

// SettingsRefusal reports the problems that make a settings document
// unappliable. It is the error ValidateSettingsText returns.
type SettingsRefusal struct {
	Problems []SettingsProblem
}

// Error lists the problems in operator words.
func (r *SettingsRefusal) Error() string {
	parts := make([]string, 0, len(r.Problems))
	for i, problem := range r.Problems {
		if i == settingsRefusalProblemLimit {
			parts = append(parts, fmt.Sprintf("and %d more", len(r.Problems)-i))
			break
		}
		parts = append(parts, problem.String())
	}
	return settingsRefusalLead + ": " + strings.Join(parts, "; ")
}

// Unwrap lets callers match the refusal class with errors.Is.
func (r *SettingsRefusal) Unwrap() error { return ErrSettingsNotAppliable }

// settingsSpaceCutset is the shell's [:space:] set, which the loader uses to skip
// blank lines and to reject whitespace inside an unquoted value.
const settingsSpaceCutset = " \t\v\f\r"

// settingsKeys are the assignments MTProxyL's loader applies. A key outside this
// set never becomes a setting: the loader drops the line, and the next rewrite of
// the file removes it. Sourced from the case block that load_settings assigns.
var settingsKeys = map[string]struct{}{
	"AD_TAG": {}, "API_ALLOW": {}, "API_ENABLED": {}, "API_LISTEN": {}, "API_TLS": {},
	"AVAILABILITY_ENABLED": {}, "AVAILABILITY_HISTORY_LIMIT": {}, "AVAILABILITY_HOST": {},
	"AVAILABILITY_INTERVAL": {}, "AVAILABILITY_PORT": {}, "AVAILABILITY_PROBES": {},
	"AVAILABILITY_SNI": {}, "AVAILABILITY_THRESHOLD": {}, "BACKUP_RETENTION_DAYS": {},
	"BLOCKLIST_COUNTRIES": {}, "CUSTOM_IP": {}, "DC_RESTART_COOLDOWN": {}, "DC_RESTART_ENABLED": {},
	"DC_RESTART_THRESHOLD": {}, "DC_THRESHOLD": {}, "ENGINE_BACKEND": {}, "ENGINE_CUSTOM_SHA256": {},
	"ENGINE_CUSTOM_URL": {}, "ENGINE_KIND": {}, "ENGINE_SERVICE_NAME": {}, "ENGINE_SERVICE_NAMING": {},
	"ENGINE_VERSION": {}, "FAKE_CERT_LEN": {}, "FRONT_SERVER": {}, "GEOBLOCK_MODE": {},
	"HTTPS_HSTS_ENABLED": {}, "HTTPS_PERMISSIONS_ENABLED": {}, "IPBLOCK_ACTION": {},
	"IPBLOCK_ENABLED": {}, "IPBLOCK_LIST": {}, "IPBLOCK_LIST6": {}, "IP_HISTORY_INTERVAL": {},
	"IP_HISTORY_LIMIT": {}, "MASKING_ENABLED": {}, "MASKING_HOST": {}, "MASKING_PORT": {},
	"MASKING_RELAY_MAX_BYTES": {}, "MTDD_OWN_TLS": {}, "MTDD_SERVICE_NAME": {}, "MTDD_WEB_DIRECT": {},
	"MTPROXYL_MODE": {}, "NGINX_ACCESS_LOG": {}, "NGINX_CUSTOM_ENABLED": {},
	"PANEL_SELFMASK_ENABLED": {}, "PANEL_SELFMASK_PATH": {}, "PANEL_SELFMASK_PREV_BASE_PATH": {},
	"PANEL_SELFMASK_PREV_LISTEN": {}, "PORT_PROFILE_MANAGER": {}, "PORT_PROFILE_REANIMATOR": {},
	"PROXY_API_PORT": {}, "PROXY_BIND_IP": {}, "PROXY_CONCURRENCY": {}, "PROXY_CONFIG_V4_URL": {},
	"PROXY_CONFIG_V6_URL": {}, "PROXY_CPUS": {}, "PROXY_DOMAIN": {}, "PROXY_MEMORY": {},
	"PROXY_METRICS_PORT": {}, "PROXY_MODE": {}, "PROXY_PORT": {}, "PROXY_PROTOCOL": {},
	"PROXY_PROTOCOL_TRUSTED_CIDRS": {}, "PROXY_SECRET_URL": {}, "SELFMASK_AUTO_RENEW": {},
	"SELFMASK_CERT_EMAIL": {}, "SELFMASK_CERT_MODE": {}, "SELFMASK_DOMAIN": {}, "SELFMASK_ENABLED": {},
	"SELFMASK_NGINX_BACKEND_PORT": {}, "SELFMASK_NGINX_SITE_NAME": {}, "SELFMASK_SITE_DIR": {},
	"SELFMASK_SITE_SOURCE": {}, "SELFMASK_TLS_PROTOCOLS": {}, "SERVER_IPS": {}, "SUPEREXPERT_ENABLED": {},
	"TOOLS_ONLY": {}, "UNKNOWN_SNI_ACTION": {}, "VLESS_ACTIVE": {}, "VLESS_DISABLED_UPSTREAMS": {},
	"VLESS_ENABLED": {}, "VLESS_HWID": {}, "VLESS_HWID_ENABLED": {}, "VLESS_ME_DISABLED": {},
	"VLESS_PORT": {}, "VLESS_SUB_UA": {}, "VLESS_WATCHDOG_ENABLED": {}, "WARP_DISABLED_UPSTREAMS": {},
	"WARP_ENABLED": {}, "WARP_ENDPOINT": {}, "WARP_EXCLUDE": {}, "WARP_FWMARK": {}, "WARP_LOCATION": {},
	"WARP_MODE": {}, "WARP_MTU": {}, "WARP_PROTO": {}, "WARP_REDIR_PORT": {}, "WARP_SOCKS_PORT": {},
	"WARP_WATCHDOG_ENABLED": {}, "WEB_BASE_PATH": {}, "WEB_CARRIER": {}, "WEB_CARRIERS": {},
	"WEB_DEBUG": {}, "WEB_DEBUG_SIDEBAND": {}, "WEB_DECOY_DIR": {}, "WEB_DECOY_MODE": {},
	"WEB_DECOY_RESOLVE": {}, "WEB_DECOY_UPSTREAM": {}, "WEB_DNS_CHECK": {}, "WEB_DOMAIN": {},
	"WEB_ENABLED": {}, "WEB_FP_SEED": {}, "WEB_FRONTEND": {}, "WEB_HAPROXY_CERT": {}, "WEB_HOSTS": {},
	"WEB_LAYOUT": {}, "WEB_LISTEN_ADDR": {}, "WEB_LISTEN_PORT": {}, "WEB_MTDD_HTTP2": {},
	"WEB_MTDD_RTC": {}, "WEB_MTPROXY_PORT": {}, "WEB_ONLY_PREV_NFT": {}, "WEB_ONLY_PREV_ZAPRET2": {},
	"WEB_PUBLIC_PORT": {}, "WEB_SECRET_MODE": {}, "WEB_TARGET_ENABLED": {}, "WEB_TARGET_PORT": {},
	"WEB_TARGET_PREV_PP_CIDRS": {}, "WEB_TARGET_PREV_PUBLIC_PORT": {}, "WEB_TARGET_PREV_SAVED": {},
	"WEB_TLS_PORT": {}, "WEB_TRUSTED_PROXY_CIDRS": {},
}

// settingsValueRule describes one setting whose value the loader does not keep
// verbatim: it keeps the written value only while accepts holds, and otherwise
// runs on substitute.
type settingsValueRule struct {
	// substitute is how the refusal names the value the service would use
	// instead, already quoted where a quoted value reads better.
	substitute string
	// accepts reports whether the loader keeps the written value.
	accepts func(value string) bool
}

// settingsBasePathPattern is the base path the loader keeps: one or more
// /-separated segments of letters, digits, underscore and dash, the first
// character alphanumeric. Anything else becomes an empty base path.
var settingsBasePathPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*(/[A-Za-z0-9][A-Za-z0-9_-]*)*$`)

// settingsValueRules are the settings whose written value MTProxyL replaces with
// a different one rather than refusing. A setting absent from this map is stored
// as written (but see checkTransport and checkBindAddress for the two checks that
// depend on more than one line).
var settingsValueRules = map[string]settingsValueRule{
	"PROXY_PORT":         portRule("443"),
	"PROXY_METRICS_PORT": portRule("9090"),
	"PROXY_API_PORT":     portRule("9091"),
	"MASKING_PORT":       portRule("443"),
	"WEB_PUBLIC_PORT":    portRule("443"),
	"WEB_LISTEN_PORT":    portRule("15080"),
	"WEB_TLS_PORT":       portRule("15444"),
	"WEB_MTPROXY_PORT":   portRule("15443"),

	"MTPROXYL_MODE":      vocabularyRule("manager", "manager", "reanimator"),
	"GEOBLOCK_MODE":      vocabularyRule("blacklist", "blacklist", "whitelist"),
	"ENGINE_BACKEND":     vocabularyRule("binary", "docker", "binary"),
	"ENGINE_KIND":        vocabularyRule("telemt", "telemt", "mtdd"),
	"WEB_LAYOUT":         vocabularyRule("shared", "shared", "split"),
	"WEB_FRONTEND":       vocabularyRule("nginx", "nginx", "haproxy", "haproxy-nginx"),
	"WEB_CARRIER":        vocabularyRule("websocket", "https", "https-lanes", "websocket", "websocket-lanes"),
	"WEB_SECRET_MODE":    vocabularyRule("dd", "plain", "dd"),
	"WEB_DECOY_MODE":     vocabularyRule("empty", "empty", "static_directory", "http_upstream"),
	"PROXY_PROTOCOL":     vocabularyRule("false", "true", "false"),
	"UNKNOWN_SNI_ACTION": vocabularyRule("reject_handshake", "mask", "drop", "accept", "reject_handshake"),

	"WEB_BASE_PATH":     {substitute: "an empty base path", accepts: webBasePathAccepted},
	"FAKE_CERT_LEN":     minimumIntegerRule(512, "2048"),
	"PROXY_CONCURRENCY": integerRule("8192"),
}

// portRule is the rule every port setting shares: digits only, 1 to 65535.
func portRule(substitute string) settingsValueRule {
	return settingsValueRule{substitute: substitute, accepts: func(value string) bool {
		digits, ok := decimalValue(value)
		if !ok {
			return false
		}
		port, err := strconv.Atoi(digits)
		return err == nil && port >= 1 && port <= 65535
	}}
}

// vocabularyRule keeps one of spellings and replaces anything else with
// substitute.
func vocabularyRule(substitute string, spellings ...string) settingsValueRule {
	return settingsValueRule{substitute: `"` + substitute + `"`, accepts: func(value string) bool {
		return slices.Contains(spellings, value)
	}}
}

// integerRule keeps a run of digits and replaces anything else.
func integerRule(substitute string) settingsValueRule {
	return settingsValueRule{substitute: substitute, accepts: func(value string) bool {
		_, ok := decimalValue(value)
		return ok
	}}
}

// minimumIntegerRule keeps a run of digits of at least minimum and replaces
// anything else.
func minimumIntegerRule(minimum int, substitute string) settingsValueRule {
	return settingsValueRule{substitute: substitute, accepts: func(value string) bool {
		digits, ok := decimalValue(value)
		if !ok {
			return false
		}
		number, err := strconv.Atoi(digits)
		return err == nil && number >= minimum
	}}
}

// webBasePathAccepted reports the base paths the loader keeps.
func webBasePathAccepted(value string) bool {
	return value == "" || (len(value) <= 128 && settingsBasePathPattern.MatchString(value))
}

// decimalValue reports the value written as a run of ASCII digits, with the
// leading zeros the shell would also accept removed.
func decimalValue(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return "", false
		}
	}
	trimmed := strings.TrimLeft(value, "0")
	if trimmed == "" {
		return "0", true
	}
	return trimmed, true
}

// settingsAssignment is one assignment the loader would apply.
type settingsAssignment struct {
	line  int
	key   string
	value string
}

// settingsDocument is a parsed submission: the assignments the loader would apply
// and everything that would stop it applying them as written.
type settingsDocument struct {
	assignments []settingsAssignment
	byKey       map[string]settingsAssignment
	problems    []SettingsProblem
}

// ValidateSettingsText reports whether MTProxyL would apply text as written, and
// names every line it would silently ignore, drop or replace.
//
// The structural checks run first: while the document still holds lines the
// loader cannot read, a value's meaning is not settled, so reporting values at
// the same time would guess. The value, transport and bind-address checks then
// run against a document in which each setting appears exactly once.
func ValidateSettingsText(text string) error {
	document := parseSettingsDocument(text)
	if len(document.problems) > 0 {
		return &SettingsRefusal{Problems: document.problems}
	}
	document.checkValues()
	document.checkTransport()
	document.checkCarriers()
	document.checkBindAddress()
	if len(document.problems) > 0 {
		return &SettingsRefusal{Problems: document.problems}
	}
	return nil
}

// parseSettingsDocument splits text the way the loader does and records what it
// would do with each line.
func parseSettingsDocument(text string) *settingsDocument {
	document := &settingsDocument{byKey: make(map[string]settingsAssignment)}
	lines := strings.Split(text, "\n")
	terminated := strings.HasSuffix(text, "\n")
	if terminated {
		lines = lines[:len(lines)-1]
	}
	for index, line := range lines {
		document.read(line, index+1, !terminated && index == len(lines)-1)
	}
	return document
}

// read records what the loader would do with one line. unread marks the final
// line of a file that does not end with a newline, which the loader never reads.
func (d *settingsDocument) read(line string, number int, unread bool) {
	if isSkippedSettingsLine(line) {
		return
	}
	key, value, assignment := parseSettingsAssignment(line)
	if unread {
		d.refuseUnreadLastLine(line, number, key, assignment)
		return
	}
	if !assignment {
		d.refuse(number, settingsKeyHint(line), unreadableLineReason(line))
		return
	}
	d.record(number, key, value)
}

// refuseUnreadLastLine reports a final line with no terminating newline: an
// assignment there is never applied, and a line the loader could not read is
// reported with the same diagnosis it gets when it is newline-terminated. A
// skipped line (blank or a full-line comment) carries no setting and was already
// accepted before this check.
func (d *settingsDocument) refuseUnreadLastLine(line string, number int, key string, assignment bool) {
	if !assignment {
		d.refuse(number, settingsKeyHint(line), unreadableLineReason(line))
		return
	}
	d.refuse(number, key, "the file does not end with a newline, and MTProxyL never reads a last line without one, so this setting keeps its default")
}

// record accepts one assignment, or reports why the loader would not apply it.
func (d *settingsDocument) record(number int, key, value string) {
	if _, known := settingsKeys[key]; !known {
		d.refuse(number, key, "MTProxyL has no such setting: it drops the line, and the next rewrite of the file removes it")
		return
	}
	if first, seen := d.byKey[key]; seen {
		d.refuse(number, key, fmt.Sprintf("this setting is also set on line %d, and MTProxyL uses the last value only, so the earlier one is ignored", first.line))
		return
	}
	assignment := settingsAssignment{line: number, key: key, value: value}
	d.assignments = append(d.assignments, assignment)
	d.byKey[key] = assignment
}

// refuse records one problem against a line.
func (d *settingsDocument) refuse(number int, key, reason string) {
	d.problems = append(d.problems, SettingsProblem{Line: number, Key: key, Reason: reason})
}

// checkValues reports every written value the loader would replace.
func (d *settingsDocument) checkValues() {
	for _, assignment := range d.assignments {
		d.checkValue(assignment)
	}
}

// checkValue reports one written value the loader would replace.
func (d *settingsDocument) checkValue(assignment settingsAssignment) {
	rule, known := settingsValueRules[assignment.key]
	if !known || rule.accepts(assignment.value) {
		return
	}
	d.refuse(assignment.line, assignment.key, fmt.Sprintf("MTProxyL does not keep this value: it uses %s instead, without reporting an error", rule.substitute))
}

// checkTransport reports the transport settings the loader would resolve by
// discarding one of the values written.
func (d *settingsDocument) checkTransport() {
	if enabled, written := d.byKey["WEB_ENABLED"]; written {
		d.checkWebEnabled(enabled)
	}
	if mode, written := d.byKey["PROXY_MODE"]; written {
		d.checkProxyMode(mode)
	}
}

// checkWebEnabled reports a WEB_ENABLED the loader does not keep. A mode the
// loader knows is applied after this value and overwrites it, so the refusal
// names the value that mode leaves the service running with; without such a
// mode any spelling other than true or false becomes false.
func (d *settingsDocument) checkWebEnabled(enabled settingsAssignment) {
	mode, modeWritten := d.byKey["PROXY_MODE"]
	derived, modeKnown := "", false
	if modeWritten {
		derived, modeKnown = webEnabledFor(mode.value)
	}
	if modeKnown {
		if derived != enabled.value {
			d.refuse(enabled.line, "WEB_ENABLED", fmt.Sprintf("PROXY_MODE on line %d is %q, and MTProxyL keeps that mode and sets WEB_ENABLED to %q itself, so the value here is ignored; the transport is changed with the service's own web mode command, not by editing this file", mode.line, mode.value, derived))
		}
		return
	}
	if enabled.value == "true" || enabled.value == "false" {
		return
	}
	d.refuse(enabled.line, "WEB_ENABLED", `MTProxyL compares this value with true and false exactly and runs with "false" for anything else, without reporting an error`)
}

// checkProxyMode reports a PROXY_MODE the loader does not know, which it replaces
// with the mode derived from WEB_ENABLED.
func (d *settingsDocument) checkProxyMode(mode settingsAssignment) {
	if _, known := webEnabledFor(mode.value); known {
		return
	}
	d.refuse(mode.line, "PROXY_MODE", fmt.Sprintf("MTProxyL does not know this transport mode and uses %q instead, derived from WEB_ENABLED, and reports no error; the transport is changed with the service's own web mode command, not by editing this file", d.derivedMode()))
}

// derivedMode is the mode the loader substitutes for a PROXY_MODE it does not
// know, derived from the WEB_ENABLED it has already normalised.
func (d *settingsDocument) derivedMode() string {
	if enabled, written := d.byKey["WEB_ENABLED"]; written && enabled.value == "true" {
		return "combined"
	}
	return "mtproto"
}

// webEnabledFor is the WEB_ENABLED the loader derives from a written PROXY_MODE,
// and reports whether it knows the mode at all.
func webEnabledFor(mode string) (string, bool) {
	switch mode {
	case "mtproto":
		return "false", true
	case "web", "combined":
		return "true", true
	}
	return "", false
}

// telemtCarriers are the carriers the engine accepts; engineCarriers are the ones
// the engine-and-reanimator branch also recognizes.
var (
	telemtCarriers = []string{"https", "https-lanes", "websocket", "websocket-lanes"}
	engineCarriers = []string{"websocket", "https", "webrtc"}
)

// checkCarriers reports a WEB_CARRIERS list the loader would clear. The loader
// reads the engine carrier vocabulary only when the effective engine is mtdd or
// the effective MTProxyL mode is reanimator; everywhere else it accepts only the
// telemt list and clears anything else to an empty one.
func (d *settingsDocument) checkCarriers() {
	list, written := d.byKey["WEB_CARRIERS"]
	if !written || carriersAccepted(list.value, d.readsEngineCarriers()) {
		return
	}
	d.refuse(list.line, "WEB_CARRIERS", "MTProxyL does not keep this carrier list: it clears it to an empty list, without reporting an error")
}

// readsEngineCarriers reports whether the loader reaches the WEB_CARRIERS branch
// that accepts the engine carrier vocabulary. It compares the values the loader
// has already validated: an absent or unrecognized ENGINE_KIND is telemt and an
// absent or unrecognized MTPROXYL_MODE is manager, so a written default keeps
// the telemt list only.
func (d *settingsDocument) readsEngineCarriers() bool {
	kind := "telemt"
	if assignment, written := d.byKey["ENGINE_KIND"]; written && (assignment.value == "telemt" || assignment.value == "mtdd") {
		kind = assignment.value
	}
	mode := "manager"
	if assignment, written := d.byKey["MTPROXYL_MODE"]; written && (assignment.value == "manager" || assignment.value == "reanimator") {
		mode = assignment.value
	}
	return kind == "mtdd" || mode == "reanimator"
}

// carriersAccepted reports whether the loader keeps the written carrier list. An
// empty list is kept as an empty list, so it carries no loss. The telemt list is
// kept in every branch; the engine list only where the loader reads it.
func carriersAccepted(value string, engineBranch bool) bool {
	if value == "" {
		return true
	}
	carriers := strings.Split(value, ",")
	if carrierListAccepted(carriers, 4, telemtCarriers) {
		return true
	}
	return engineBranch && carrierListAccepted(carriers, 3, engineCarriers)
}

// carrierListAccepted reports a comma-separated list of at most limit carriers,
// each one of allowed.
func carrierListAccepted(carriers []string, limit int, allowed []string) bool {
	if len(carriers) > limit {
		return false
	}
	for _, carrier := range carriers {
		if !slices.Contains(allowed, carrier) {
			return false
		}
	}
	return true
}

// checkBindAddress reports a PROXY_BIND_IP that makes the service refuse to
// start. The loader returns an error from load_settings for a non-empty value
// that is not an IPv4 literal other than 0.0.0.0, and the CLI cannot run without
// that function, so this is a hard failure rather than a substitution.
func (d *settingsDocument) checkBindAddress() {
	bind, written := d.byKey["PROXY_BIND_IP"]
	if !written || bind.value == "" || bindAddressAccepted(bind.value) {
		return
	}
	d.refuse(bind.line, "PROXY_BIND_IP", "MTProxyL refuses to start with this address: it must be an IPv4 address other than 0.0.0.0, and an empty value binds every address")
}

// bindAddressAccepted reports the bind addresses the loader accepts.
func bindAddressAccepted(value string) bool {
	if value == "0.0.0.0" || strings.ContainsRune(value, ':') {
		return false
	}
	octets := strings.Split(value, ".")
	if len(octets) != 4 {
		return false
	}
	for _, octet := range octets {
		if !octetAccepted(octet) {
			return false
		}
	}
	return true
}

// octetAccepted mirrors the loader's per-octet test: one to three digits compared
// as a decimal number in the range 0 to 255. The shell's test builtin reads its
// operands as decimals, so a leading zero does not mean octal here and 08 is the
// number 8.
func octetAccepted(octet string) bool {
	if len(octet) == 0 || len(octet) > 3 {
		return false
	}
	for _, digit := range octet {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	value, err := strconv.Atoi(octet)
	return err == nil && value <= 255
}

// isSkippedSettingsLine reports the lines the loader ignores outright: blank
// lines and full-line comments.
func isSkippedSettingsLine(line string) bool {
	trimmed := strings.TrimLeft(line, settingsSpaceCutset)
	return trimmed == "" || strings.HasPrefix(trimmed, "#")
}

// parseSettingsAssignment reads one line with the loader's three patterns:
// NAME='value', NAME="value", and NAME=value with no whitespace in the value.
// ok is false for every line the patterns reject, including a quoted value
// followed by anything at all, an unquoted value containing whitespace, and a
// name that is not upper case in the first column.
func parseSettingsAssignment(line string) (key, value string, ok bool) {
	separator := strings.IndexByte(line, '=')
	if separator <= 0 {
		return "", "", false
	}
	name := line[:separator]
	if !isSettingsKey(name) {
		return "", "", false
	}
	raw := line[separator+1:]
	if len(raw) >= 2 && (raw[0] == '\'' || raw[0] == '"') {
		if quote := raw[0]; raw[len(raw)-1] == quote && !strings.ContainsRune(raw[1:len(raw)-1], rune(quote)) {
			return name, raw[1 : len(raw)-1], true
		}
		// A value that starts with a quote but does not close it as the last
		// character is not a quoted value; the loader then reads it with the
		// unquoted pattern, quotes included, when it holds no whitespace.
	}
	if strings.ContainsAny(raw, settingsSpaceCutset) {
		return "", "", false
	}
	return name, raw, true
}

// isSettingsKey reports whether name matches the loader's key pattern,
// [A-Z_][A-Z0-9_]*.
func isSettingsKey(name string) bool {
	for index, character := range name {
		if character == '_' || (character >= 'A' && character <= 'Z') {
			continue
		}
		if index > 0 && character >= '0' && character <= '9' {
			continue
		}
		return false
	}
	return name != ""
}

// settingsKeyHintPattern matches a setting name as an operator writes one,
// including a wrongly cased one, so a refusal can name the key the line was meant
// to assign.
var settingsKeyHintPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// settingsKeyHint returns the setting name a line appears to assign, so a refusal
// can point at it even when the loader reads no value from the line.
func settingsKeyHint(line string) string {
	name, _, _ := strings.Cut(strings.TrimLeft(line, settingsSpaceCutset), "=")
	if settingsKeyHintPattern.MatchString(name) {
		return name
	}
	return ""
}

// unreadableLineReason explains, in operator words, why the loader reads no
// assignment from a line that is neither blank nor a comment.
func unreadableLineReason(line string) string {
	if strings.HasSuffix(line, "\r") {
		return "this file uses Windows line endings, and MTProxyL reads no line that ends with a carriage return; save the file with Unix line endings so the settings take effect"
	}
	if strings.TrimLeft(line, settingsSpaceCutset) != line {
		return "MTProxyL reads a setting only when its name starts in the first column, so this line is skipped and its setting keeps its default"
	}
	separator := strings.IndexByte(line, '=')
	if separator < 0 {
		return `MTProxyL reads only NAME='value', NAME="value" or NAME=value lines, so this line is skipped`
	}
	if name := line[:separator]; !isSettingsKey(name) {
		return "MTProxyL matches a setting name as upper case letters, digits and underscores only, so this line assigns nothing and the setting it was meant for keeps its default"
	}
	value := line[separator+1:]
	switch {
	case strings.ContainsRune(value, '#'):
		return "MTProxyL treats only a whole line starting with # as a comment, so the rest of this line makes it unreadable and its setting keeps its default"
	case strings.HasPrefix(value, "'") || strings.HasPrefix(value, `"`):
		return "MTProxyL reads a quoted value only when the closing quote is the last character of the line, so this line is skipped and its setting keeps its default"
	}
	return `MTProxyL reads an unquoted value only when it contains no whitespace, so this line is skipped and its setting keeps its default`
}
