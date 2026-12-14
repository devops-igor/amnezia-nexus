package mtproxyl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// The three outcomes a save publishes after it observes the serving process.
// Applied means the host's listening sockets show every transport the saved
// settings intend, on the intended endpoints, with every owner positively
// attributed (the intended engine process for transport listeners, the managed
// frontend unit for the public WEB listener), AND the saved document asserts
// no value this evidence cannot certify. NotApplied is a definite contradiction
// (a missing or wrong listener, a stopped service, a different-name owner on
// the intended endpoint, or a service view that disagrees with the saved
// settings). Unknown is the default: the check could not establish applied or
// not applied, the evidence is partial, a setting's effective value is
// unmeasured, or the topology cannot be attributed.
const (
	OutcomeApplied    = "applied"
	OutcomeNotApplied = "not_applied"
	OutcomeUnknown    = "unknown"
)

// AppliedState is the outcome of one post-save verification, with the operator
// reason. The reason is built from the saved settings and parsed socket/service
// data only, never from raw remote command output.
type AppliedState struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}

// listenerExpectation is one listening socket the saved settings require.
// address is the intended local bind: empty means any wildcard address (the
// upstream default when no explicit bind is configured), "0.0.0.0" and "::"
// are the family-specific wildcards, and any other value is the exact IP.
// process is the owner the socket must show: the managed engine for transport
// listeners and the managed frontend for the public WEB listener. unit is the
// systemd unit that positively attributes a public WEB listener; empty means
// the process name alone is the attribution (engine listeners).
type listenerExpectation struct {
	label   string
	address string
	port    int
	process string
	unit    string
}

// socketProcess is one owning process parsed from an ss row: the kernel comm
// name and the pid, which the public WEB listener needs for unit attribution.
type socketProcess struct {
	name string
	pid  int
}

// socketListener is one TCP listener parsed from `ss -ltnp`.
type socketListener struct {
	address   string
	port      int
	processes []socketProcess
}

var (
	settingsServiceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
	settingsNamePattern        = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	ssProcessPattern           = regexp.MustCompile(`\("([^"]+)",pid=([0-9]+)`)
)

// certifiedListenerSettings are the saved settings whose values the verifier
// positively establishes from the transport view, the attributed listening
// sockets and the manager's own support checks: the values it derives the
// intended listener placement and owner identity from. Every other key written
// in the saved document is an unverified runtime value, because the raw save
// writes settings.conf only and never renders or reloads the engine or
// frontend configuration. The policy is default-deny: a setting this build
// does not positively certify, including one added upstream later, makes the
// outcome unknown instead of leaking an optimistic "applied".
var certifiedListenerSettings = map[string]struct{}{
	"PROXY_MODE":            {},
	"WEB_ENABLED":           {},
	"WEB_LAYOUT":            {},
	"PROXY_PORT":            {},
	"WEB_PUBLIC_PORT":       {},
	"WEB_LISTEN_PORT":       {},
	"WEB_MTPROXY_PORT":      {},
	"PROXY_BIND_IP":         {},
	"WEB_LISTEN_ADDR":       {},
	"WEB_FRONTEND":          {},
	"FRONT_SERVER":          {},
	"MTPROXYL_MODE":         {},
	"ENGINE_BACKEND":        {},
	"ENGINE_KIND":           {},
	"ENGINE_SERVICE_NAMING": {},
	"ENGINE_SERVICE_NAME":   {},
	"MTDD_SERVICE_NAME":     {},
	"MTDD_OWN_TLS":          {},
	"MTDD_WEB_DIRECT":       {},
}

// requiredWebViewFields are the fields of `mtproxyl web json` this check
// reads; a missing one means the service view is not readable, not a mismatch.
var requiredWebViewFields = []string{
	"enabled", "proxy_mode", "mtproto_enabled", "frontend", "layout",
	"public_port", "proxy_port", "listen_port", "mtproxy_port",
}

// VerifyApplied compares the saved settings with what the host is listening on
// and what the service reports about itself. The caller bounds ctx; no retry is
// issued. Only the listening sockets from `ss -ltnp` prove a transport is
// serving: status --json and web json are loaded-settings echoes that print
// even while the service is stopped, so they can contradict the saved settings
// (a definite failure) but can never establish "applied".
func VerifyApplied(ctx context.Context, client ssh.SSHClient, settingsText string) AppliedState {
	if client == nil {
		return AppliedState{Outcome: OutcomeUnknown, Reason: "verification could not run: no SSH client is available"}
	}

	intended := parseIntendedSettings(settingsText)
	if state, decided := verifyServiceViews(ctx, client, intended); decided {
		return state
	}

	expectations, unsupported := intended.listenerExpectations()
	if unsupported != "" {
		return AppliedState{Outcome: OutcomeUnknown, Reason: unsupported}
	}

	state := verifyListeners(ctx, client, expectations)
	if state.Outcome != OutcomeApplied {
		return state
	}
	return certifySettings(state, intended)
}

// verifyServiceViews runs the service-view reads and support checks in order.
// A contradiction the view proves is definite (not_applied); an unsupported
// frontend is unknown, but only after the view has had its chance to
// contradict the intent.
func verifyServiceViews(ctx context.Context, client ssh.SSHClient, intended intendedSettings) (AppliedState, bool) {
	status, state, decided := readMTProxyLStatus(ctx, client)
	if decided {
		return state, true
	}
	if state, failed := checkServiceStatus(status, intended); failed {
		return state, true
	}
	if problem := intended.earlySupportProblem(); problem != "" {
		return AppliedState{Outcome: OutcomeUnknown, Reason: problem}, true
	}
	web, state, decided := readMTProxyLWebView(ctx, client)
	if decided {
		return state, true
	}
	if state, failed := checkServiceWebView(web, intended); failed {
		return state, true
	}
	if problem := intended.webFrontSupportProblem(); problem != "" {
		return AppliedState{Outcome: OutcomeUnknown, Reason: problem}, true
	}
	return AppliedState{}, false
}

// certifySettings enforces the default-deny value policy: the sockets and the
// attributed owners prove listener placement only, so a saved document that
// also asserts any value this evidence cannot certify is reported unknown with
// the verified listener detail and the unverified keys, never applied.
func certifySettings(state AppliedState, intended intendedSettings) AppliedState {
	if len(intended.unverified) == 0 {
		return state
	}
	return AppliedState{
		Outcome: OutcomeUnknown,
		Reason:  state.Reason + ", but the saved settings also set " + strings.Join(intended.unverified, ", ") + ", which the listening sockets cannot certify",
	}
}

// parseIntendedSettings reproduces the parts of MTProxyL's load_settings that
// determine the intended transport and listeners. Only assignments the loader
// reads are considered: complete newline-terminated lines matching one of its
// three assignment shapes, last value wins, and values the loader replaces fall
// back to the same defaults it substitutes.
func parseIntendedSettings(settingsText string) intendedSettings {
	values := parseSettingsValues(settingsText)
	mode, webEnabled := resolveTransportMode(values)
	kind := resolveVocabulary(values, "ENGINE_KIND", "telemt", "telemt", "mtdd")
	proxyBindIP, proxyBindProblem := resolveProxyBindIP(values)
	return intendedSettings{
		mode:             mode,
		webEnabled:       webEnabled,
		layout:           resolveVocabulary(values, "WEB_LAYOUT", "shared", "shared", "split"),
		proxyPort:        settingsPortValue(values, "PROXY_PORT", 443),
		webPublicPort:    settingsPortValue(values, "WEB_PUBLIC_PORT", 443),
		webListenPort:    settingsPortValue(values, "WEB_LISTEN_PORT", 15080),
		webMtproxyPort:   settingsPortValue(values, "WEB_MTPROXY_PORT", 15443),
		proxyBindIP:      proxyBindIP,
		proxyBindProblem: proxyBindProblem,
		webListenAddr:    resolveWebListenAddress(values),
		engineKind:       kind,
		engineBackend:    resolveVocabulary(values, "ENGINE_BACKEND", "binary", "docker", "binary"),
		engineProcess:    resolveEngineProcess(values, kind),
		managerMode:      resolveVocabulary(values, "MTPROXYL_MODE", "manager", "manager", "reanimator"),
		webFrontend:      resolveVocabulary(values, "WEB_FRONTEND", "nginx", "nginx", "haproxy", "haproxy-nginx"),
		webFront:         resolveVocabulary(values, "FRONT_SERVER", "nginx", "nginx", "caddy", "haproxy"),
		mtddNativeWeb:    kind == "mtdd" && (values["MTDD_OWN_TLS"] == "true" || values["MTDD_WEB_DIRECT"] == "true"),
		unverified:       uncertifiedSettings(values),
	}
}

// intendedSettings is the effective transport configuration the submitted
// settings text asks MTProxyL to run.
type intendedSettings struct {
	mode             string
	webEnabled       bool
	layout           string
	proxyPort        int
	webPublicPort    int
	webListenPort    int
	webMtproxyPort   int
	proxyBindIP      string
	proxyBindProblem string
	webListenAddr    string
	engineKind       string
	engineBackend    string
	engineProcess    string
	managerMode      string
	webFrontend      string
	webFront         string
	mtddNativeWeb    bool
	unverified       []string
}

// uncertifiedSettings returns every key the saved document writes that the
// verifier does not positively certify, sorted for a stable operator reason.
// Default-deny: a new upstream setting lands here without a code change.
func uncertifiedSettings(values map[string]string) []string {
	var keys []string
	for key := range values {
		if _, ok := certifiedListenerSettings[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

// resolveProxyBindIP normalises PROXY_BIND_IP the way load_settings validates
// it: empty means no explicit bind (all addresses); a non-empty valid local
// IPv4 literal is the exact bind. Upstream fails to load settings for an
// invalid value, so the verification reports that shape as unsupported.
func resolveProxyBindIP(values map[string]string) (string, string) {
	raw, ok := values["PROXY_BIND_IP"]
	if !ok || raw == "" {
		return "", ""
	}
	if strings.Contains(raw, ":") || raw == "0.0.0.0" {
		return "", "the saved PROXY_BIND_IP is not a valid local IPv4 bind address"
	}
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() == nil {
		return "", "the saved PROXY_BIND_IP is not a valid local IPv4 bind address"
	}
	return ip.To4().String(), ""
}

// resolveWebListenAddress normalises WEB_LISTEN_ADDR with the loader's
// fallback: only a valid IPv4 literal is kept, anything else becomes 127.0.0.1.
func resolveWebListenAddress(values map[string]string) string {
	raw := values["WEB_LISTEN_ADDR"]
	if raw == "" || strings.Contains(raw, ":") {
		return "127.0.0.1"
	}
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() == nil {
		return "127.0.0.1"
	}
	return ip.To4().String()
}

// listenerExpectations derives what the model says each enabled transport must
// be listening on. Settings shapes whose listener placement this check cannot
// derive return an unknown reason instead of a guess.
func (s intendedSettings) listenerExpectations() ([]listenerExpectation, string) {
	if problem := s.listenerSupportProblem(); problem != "" {
		return nil, problem
	}
	switch s.mode {
	case "web":
		return s.webListenerExpectations(), ""
	case "combined":
		return s.combinedListenerExpectations(), ""
	default:
		return s.mtprotoListenerExpectations(), ""
	}
}

func (s intendedSettings) listenerSupportProblem() string {
	if problem := s.earlySupportProblem(); problem != "" {
		return problem
	}
	return s.webFrontSupportProblem()
}

// earlySupportProblem covers settings shapes whose listener placement cannot
// be derived at all; those are unknown before any service-view contradiction
// can be checked.
func (s intendedSettings) earlySupportProblem() string {
	switch {
	case s.managerMode != "manager":
		return "verification cannot derive the managed listeners while MTPROXYL_MODE is reanimator"
	case s.engineBackend != "binary":
		return "the host socket view cannot identify the engine process behind a Docker-published port"
	case s.proxyBindProblem != "":
		return s.proxyBindProblem
	case s.webEnabled && s.mtddNativeWeb:
		return "verification does not cover mtdd native TLS WEB listeners"
	}
	return ""
}

// webFrontSupportProblem covers a WEB transport whose configured frontend this
// verifier cannot attribute. FRONT_SERVER is upstream's actual front selection
// (nginx, caddy or haproxy); WEB_FRONTEND is the engine-facing selector. A
// valid non-nginx selection is unsupported, never a definite failure.
func (s intendedSettings) webFrontSupportProblem() string {
	if !s.webEnabled {
		return ""
	}
	if s.webFront != "nginx" {
		return "verification does not cover the " + s.webFront + " WEB frontend"
	}
	if s.webFrontend != "nginx" {
		return "verification does not cover the " + s.webFrontend + " WEB frontend"
	}
	return ""
}

func (s intendedSettings) mtprotoListenerExpectations() []listenerExpectation {
	return []listenerExpectation{
		{label: "MTProto listener", address: s.proxyBindIP, port: s.proxyPort, process: s.engineProcess},
	}
}

// parseSettingsValues reads the assignments MTProxyL's load_settings would read.
// A final line without a newline is ignored because the loader's read loop stops
// on a partial line; an unrecognized line assigns nothing.
func parseSettingsValues(settingsText string) map[string]string {
	values := make(map[string]string)
	rest := settingsText
	for {
		newline := strings.IndexByte(rest, '\n')
		if newline < 0 {
			break
		}
		line := rest[:newline]
		rest = rest[newline+1:]
		if key, value, ok := loaderAssignment(line); ok {
			values[key] = value
		}
	}
	return values
}

// loaderAssignment reads one line with the loader's three shapes:
// NAME='value', NAME="value", or NAME=value with no whitespace anywhere in the
// value. Full-line comments and blank lines assign nothing.
func loaderAssignment(line string) (string, string, bool) {
	trimmed := strings.TrimLeft(line, " \t\v\f\r")
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	separator := strings.IndexByte(line, '=')
	if separator <= 0 || !isSettingsName(line[:separator]) {
		return "", "", false
	}
	key := line[:separator]
	raw := line[separator+1:]
	if value, ok := quotedSettingsValue(raw); ok {
		return key, value, true
	}
	if strings.ContainsAny(raw, " \t\v\f\r") {
		return "", "", false
	}
	return key, raw, true
}

// isSettingsName matches the loader's key pattern, [A-Z_][A-Z0-9_]*.
func isSettingsName(name string) bool {
	return settingsNamePattern.MatchString(name)
}

// quotedSettingsValue reads a single-quoted or double-quoted value only when the
// closing quote is the last character and the same quote does not appear inside.
func quotedSettingsValue(raw string) (string, bool) {
	if len(raw) < 2 || (raw[0] != '\'' && raw[0] != '"') {
		return "", false
	}
	quote := raw[0]
	if raw[len(raw)-1] != quote || strings.ContainsRune(raw[1:len(raw)-1], rune(quote)) {
		return "", false
	}
	return raw[1 : len(raw)-1], true
}

// resolveTransportMode reproduces the loader's transport resolution:
// PROXY_MODE wins when written and known; otherwise the mode is derived from the
// normalized WEB_ENABLED value, which is true only when spelled exactly "true".
func resolveTransportMode(values map[string]string) (string, bool) {
	webEnabled := values["WEB_ENABLED"] == "true"
	if written, ok := values["PROXY_MODE"]; ok {
		switch written {
		case "mtproto":
			return "mtproto", false
		case "web":
			return "web", true
		case "combined":
			return "combined", true
		}
	}
	if webEnabled {
		return "combined", true
	}
	return "mtproto", false
}

// resolveVocabulary keeps a written value only when it is one of the accepted
// spellings; anything else gets the loader's fallback.
func resolveVocabulary(values map[string]string, key, fallback string, accepted ...string) string {
	raw, ok := values[key]
	if !ok {
		return fallback
	}
	for _, candidate := range accepted {
		if raw == candidate {
			return raw
		}
	}
	return fallback
}

// settingsPortValue mirrors the loader's port validation: a run of digits whose
// numeric value is 1..65535, otherwise the setting's default.
func settingsPortValue(values map[string]string, key string, fallback int) int {
	raw, ok := values[key]
	if !ok || raw == "" {
		return fallback
	}
	for index := 0; index < len(raw); index++ {
		if raw[index] < '0' || raw[index] > '9' {
			return fallback
		}
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return fallback
	}
	return port
}

// resolveEngineProcess derives the process name the engine binary will show in
// the socket view. MTProxyL names its binary from ENGINE_SERVICE_NAMING and
// ENGINE_SERVICE_NAME (or MTDD_SERVICE_NAME for mtdd), and the kernel truncates
// that name in ss output to 15 characters.
func resolveEngineProcess(values map[string]string, engineKind string) string {
	if engineKind == "mtdd" {
		if name := settingsServiceName(values, "MTDD_SERVICE_NAME"); name != "" {
			return socketProcessName(name)
		}
		return socketProcessName("mtproxyl-mtdd")
	}
	if resolveVocabulary(values, "ENGINE_SERVICE_NAMING", "", "random", "standard") == "random" {
		if name := settingsServiceName(values, "ENGINE_SERVICE_NAME"); name != "" {
			return socketProcessName(name)
		}
	}
	return socketProcessName("mtproxyl-telemt")
}

// settingsServiceName applies the loader's service-name validation regex.
func settingsServiceName(values map[string]string, key string) string {
	raw := values[key]
	if settingsServiceNamePattern.MatchString(raw) {
		return raw
	}
	return ""
}

// socketProcessName truncates to the kernel's comm length, which is what ss
// prints for a process.
func socketProcessName(name string) string {
	const commLimit = 15
	if len(name) > commLimit {
		return name[:commLimit]
	}
	return name
}

// readMTProxyLStatus reads `mtproxyl status --json`. Its port and web fields echo
// settings.conf even when stopped, so only the service state and the loaded
// PROXY_PORT are compared; a successful echo is never proof of a listener.
func readMTProxyLStatus(ctx context.Context, client ssh.SSHClient) (statusView, AppliedState, bool) {
	output, _, code, err := client.RunCommand(ctx, fmt.Sprintf("%s status --json", DefaultCLIPath))
	if err != nil || code != 0 {
		return statusView{}, commandReadFailure("mtproxyl status --json", code, err), true
	}
	var view statusView
	if err := json.Unmarshal([]byte(output), &view); err != nil {
		return statusView{}, AppliedState{Outcome: OutcomeUnknown, Reason: "mtproxyl status --json did not return a readable service view"}, true
	}
	if view.Status == nil || view.Port == nil {
		return statusView{}, AppliedState{Outcome: OutcomeUnknown, Reason: "mtproxyl status --json did not report the service state and port"}, true
	}
	return view, AppliedState{}, false
}

// readMTProxyLWebView reads `mtproxyl web json`. It is the service's configured
// transport view; it can contradict the saved settings, but a matching view is
// only an echo of settings.conf and is not proof of a listener.
func readMTProxyLWebView(ctx context.Context, client ssh.SSHClient) (webView, AppliedState, bool) {
	output, _, code, err := client.RunCommand(ctx, fmt.Sprintf("%s web json", DefaultCLIPath))
	if err != nil || code != 0 {
		return webView{}, commandReadFailure("mtproxyl web json", code, err), true
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(output), &raw); err != nil {
		return webView{}, AppliedState{Outcome: OutcomeUnknown, Reason: "mtproxyl web json did not return a readable service view"}, true
	}
	for _, field := range requiredWebViewFields {
		if _, ok := raw[field]; !ok {
			return webView{}, AppliedState{Outcome: OutcomeUnknown, Reason: "mtproxyl web json did not report " + field}, true
		}
	}
	var view webView
	if err := json.Unmarshal([]byte(output), &view); err != nil {
		return webView{}, AppliedState{Outcome: OutcomeUnknown, Reason: "mtproxyl web json did not return a readable service view"}, true
	}
	return view, AppliedState{}, false
}

// checkServiceStatus rejects a service that is not running or reports a
// different loaded PROXY_PORT than the saved settings intend.
func checkServiceStatus(view statusView, intended intendedSettings) (AppliedState, bool) {
	if *view.Status != "running" {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports the service is not running (status %q)", *view.Status)}, true
	}
	if *view.Port != intended.proxyPort {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports PROXY_PORT %d, the saved settings intend %d", *view.Port, intended.proxyPort)}, true
	}
	return AppliedState{}, false
}

// checkServiceWebView rejects a service view whose configured transport,
// layout or ports contradict the saved settings. Agreement is not accepted as
// proof: the socket check below is required.
func checkServiceWebView(view webView, intended intendedSettings) (AppliedState, bool) {
	if view.ProxyMode != intended.mode {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports proxy_mode %q, the saved settings intend %q", view.ProxyMode, intended.mode)}, true
	}
	if view.Enabled != intended.webEnabled {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports WEB enabled=%t, the saved settings intend %t", view.Enabled, intended.webEnabled)}, true
	}
	if view.MtprotoEnabled != (intended.mode != "web") {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports mtproto_enabled=%t, the saved settings intend %t", view.MtprotoEnabled, intended.mode != "web")}, true
	}
	expectedLayout := intended.layout
	if intended.mode == "web" {
		expectedLayout = "web"
	}
	if view.Layout != expectedLayout {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports layout %q, the saved settings intend %q", view.Layout, expectedLayout)}, true
	}
	if view.ProxyPort != intended.proxyPort {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports proxy_port %d, the saved settings intend %d", view.ProxyPort, intended.proxyPort)}, true
	}
	if !intended.webEnabled {
		return AppliedState{}, false
	}
	if state, failed := checkServiceWebPorts(view, intended); failed {
		return state, true
	}
	return AppliedState{}, false
}

// checkServiceWebPorts compares the WEB frontend and ports the service reports
// with the intended settings when a WEB transport is enabled.
func checkServiceWebPorts(view webView, intended intendedSettings) (AppliedState, bool) {
	if view.Frontend != intended.webFrontend {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports frontend %q, the saved settings intend %q", view.Frontend, intended.webFrontend)}, true
	}
	if view.Front != "" && view.Front != intended.webFront {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports front %q, the saved settings intend %q", view.Front, intended.webFront)}, true
	}
	if view.PublicPort != intended.effectiveWebPublicPort() {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports public_port %d, the saved settings intend %d", view.PublicPort, intended.effectiveWebPublicPort())}, true
	}
	if view.ListenPort != intended.webListenPort {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports listen_port %d, the saved settings intend %d", view.ListenPort, intended.webListenPort)}, true
	}
	if view.MtproxyPort != intended.webMtproxyPort {
		return AppliedState{Outcome: OutcomeNotApplied, Reason: fmt.Sprintf("MTProxyL reports mtproxy_port %d, the saved settings intend %d", view.MtproxyPort, intended.webMtproxyPort)}, true
	}
	return AppliedState{}, false
}

// statusView is the subset of `mtproxyl status --json` this check reads.
type statusView struct {
	Status *string `json:"status"`
	Port   *int    `json:"port"`
}

// webView is the subset of `mtproxyl web json` this check reads.
type webView struct {
	Enabled        bool   `json:"enabled"`
	ProxyMode      string `json:"proxy_mode"`
	MtprotoEnabled bool   `json:"mtproto_enabled"`
	Frontend       string `json:"frontend"`
	Front          string `json:"front"`
	Layout         string `json:"layout"`
	PublicPort     int    `json:"public_port"`
	ProxyPort      int    `json:"proxy_port"`
	ListenPort     int    `json:"listen_port"`
	MtproxyPort    int    `json:"mtproxy_port"`
}

// verifyListeners reads the host's listening TCP sockets and requires every
// expected listener at its intended local endpoint with its owner positively
// attributed. A definite failure observed here outranks an ambiguous one. For a
// public WEB listener the owner's identity is the managed frontend unit, read
// from the socket process's cgroup; a matching process name alone is not
// identity. When some expectations are confirmed and another is not, the reason
// names the confirmed part and says the rest is unknown.
func verifyListeners(ctx context.Context, client ssh.SSHClient, expectations []listenerExpectation) AppliedState {
	output, _, code, err := client.RunSudoCommand(ctx, "ss -ltnp")
	if err != nil || code != 0 {
		return commandReadFailure("listening sockets (ss -ltnp)", code, err)
	}
	listeners, err := parseSocketListeners(output)
	if err != nil {
		return AppliedState{Outcome: OutcomeUnknown, Reason: "could not read the host's listening sockets: " + err.Error()}
	}

	attribute := func(pid int) (bool, string) {
		return attributePIDToUnit(ctx, client, pid, publicWebUnit)
	}
	return evaluateListeners(expectations, listeners, attribute)
}

// evaluateListeners applies every expectation and assembles the outcome. A
// definite failure returns immediately; when some listeners are confirmed and
// another is ambiguous, the reason names both parts.
func evaluateListeners(expectations []listenerExpectation, listeners []socketListener, attribute func(int) (bool, string)) AppliedState {
	appliedParts := make([]string, 0, len(expectations))
	ambiguous := ""
	for _, expectation := range expectations {
		definite, unknown := evaluateListener(expectation, listeners, attribute)
		if definite != "" {
			return AppliedState{Outcome: OutcomeNotApplied, Reason: definite}
		}
		if unknown != "" {
			if ambiguous == "" {
				ambiguous = unknown
			}
			continue
		}
		appliedParts = append(appliedParts, expectation.describe())
	}
	if ambiguous == "" {
		return AppliedState{Outcome: OutcomeApplied, Reason: "confirmed " + strings.Join(appliedParts, "; ")}
	}
	return partialUnknownState(appliedParts, ambiguous)
}

func partialUnknownState(appliedParts []string, reason string) AppliedState {
	if len(appliedParts) == 0 {
		return AppliedState{Outcome: OutcomeUnknown, Reason: reason}
	}
	return AppliedState{
		Outcome: OutcomeUnknown,
		Reason:  "confirmed " + strings.Join(appliedParts, "; ") + ", but the rest is unknown: " + reason,
	}
}

// evaluateListener returns either a definite failure, an ambiguity, or neither
// when the expected listener is present at its intended address and port with
// its owner positively attributed.
func evaluateListener(expectation listenerExpectation, listeners []socketListener, attribute func(int) (bool, string)) (definite, unknown string) {
	onPort := listenersOnPort(listeners, expectation.port)
	if len(onPort) == 0 {
		return fmt.Sprintf("no listener on intended %s %s", expectation.label, expectation.endpoint()), ""
	}
	onEndpoint := listenersOnEndpoint(onPort, expectation.address)
	if len(onEndpoint) == 0 {
		return fmt.Sprintf("intended %s %s is bound at %s instead, not the intended local address", expectation.label, expectation.endpoint(), observedEndpoints(onPort)), ""
	}
	if expectation.unit != "" {
		return evaluateAttributedListener(expectation, onEndpoint, attribute)
	}
	if listenerHasProcess(onEndpoint, expectation.process) {
		return "", ""
	}
	if listenerProcessUnknown(onEndpoint) {
		return "", fmt.Sprintf("listener on intended %s %s does not expose its process, so process %q cannot be confirmed", expectation.label, expectation.endpoint(), expectation.process)
	}
	return fmt.Sprintf("intended %s %s is held by %s, not the intended process %q", expectation.label, expectation.endpoint(), strings.Join(observedProcessNames(onEndpoint), ", "), expectation.process), ""
}

// describe renders one satisfied expectation for the applied reason.
func (e listenerExpectation) describe() string {
	base := fmt.Sprintf("%s on %s with process %s", e.label, e.endpoint(), e.process)
	if e.unit != "" {
		base += " in unit " + e.unit
	}
	return base
}

// endpoint renders the intended local endpoint: any-address wildcard as "*",
// family wildcards literally, and IPv6 addresses bracketed.
func (e listenerExpectation) endpoint() string {
	return formatEndpoint(e.address, e.port)
}

func formatEndpoint(address string, port int) string {
	switch {
	case address == "" || address == "*":
		return fmt.Sprintf("*:%d", port)
	case strings.Contains(address, ":"):
		return fmt.Sprintf("[%s]:%d", address, port)
	default:
		return fmt.Sprintf("%s:%d", address, port)
	}
}

// listenersOnEndpoint keeps the listeners whose observed local address matches
// the intended bind, preserving family and wildcard semantics: an empty
// intended bind accepts any wildcard address, a family wildcard only its own
// family, and a specific address only that exact address.
func listenersOnEndpoint(listeners []socketListener, intended string) []socketListener {
	var matches []socketListener
	for _, listener := range listeners {
		if addressMatches(intended, listener.address) {
			matches = append(matches, listener)
		}
	}
	return matches
}

func addressMatches(intended, observed string) bool {
	if intended == "" {
		return observed == "*" || observed == "0.0.0.0" || observed == "::"
	}
	return observed == intended
}

func observedEndpoints(listeners []socketListener) string {
	seen := make(map[string]struct{})
	var endpoints []string
	for _, listener := range listeners {
		endpoint := formatEndpoint(listener.address, listener.port)
		if processes := observedProcessNames([]socketListener{listener}); len(processes) > 0 {
			endpoint += " (" + strings.Join(processes, ", ") + ")"
		}
		if _, ok := seen[endpoint]; ok {
			continue
		}
		seen[endpoint] = struct{}{}
		endpoints = append(endpoints, endpoint)
	}
	sort.Strings(endpoints)
	return strings.Join(endpoints, ", ")
}

func listenersOnPort(listeners []socketListener, port int) []socketListener {
	var matches []socketListener
	for _, listener := range listeners {
		if listener.port == port {
			matches = append(matches, listener)
		}
	}
	return matches
}

func listenerHasProcess(listeners []socketListener, process string) bool {
	for _, listener := range listeners {
		for _, owner := range listener.processes {
			if owner.name == process {
				return true
			}
		}
	}
	return false
}

func listenerProcessUnknown(listeners []socketListener) bool {
	for _, listener := range listeners {
		if len(listener.processes) == 0 {
			return true
		}
	}
	return false
}

func observedProcessNames(listeners []socketListener) []string {
	seen := make(map[string]struct{})
	var names []string
	for _, listener := range listeners {
		for _, owner := range listener.processes {
			if _, ok := seen[owner.name]; ok {
				continue
			}
			seen[owner.name] = struct{}{}
			names = append(names, owner.name)
		}
	}
	sort.Strings(names)
	return names
}

// parseSocketListeners parses the local address and owning processes of each
// LISTEN row in `ss -ltnp` output. A header-only result is a valid empty list;
// output that is neither the header nor any LISTEN row is unreadable.
func parseSocketListeners(output string) ([]socketListener, error) {
	if strings.TrimSpace(output) == "" {
		return nil, errors.New("the socket view was empty")
	}
	recognized := false
	var listeners []socketListener
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "State") || strings.HasPrefix(line, "Netid") {
			recognized = true
			continue
		}
		if !strings.HasPrefix(line, "LISTEN") {
			continue
		}
		recognized = true
		listener, err := parseSocketListenerLine(line)
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	if !recognized {
		return nil, errors.New("the socket view did not contain ss output")
	}
	return listeners, nil
}

func parseSocketListenerLine(line string) (socketListener, error) {
	head := line
	processAt := strings.Index(line, "users:(")
	if processAt >= 0 {
		head = line[:processAt]
	}
	fields := strings.Fields(head)
	if len(fields) < 4 {
		return socketListener{}, errors.New("a socket line did not carry a local address")
	}
	address, port, err := parseLocalEndpoint(fields[3])
	if err != nil {
		return socketListener{}, err
	}
	var processes []socketProcess
	if processAt >= 0 {
		for _, match := range ssProcessPattern.FindAllStringSubmatch(line[processAt:], -1) {
			pid, err := strconv.Atoi(match[2])
			if err != nil {
				return socketListener{}, errors.New("a socket line carried a non-numeric process id")
			}
			processes = append(processes, socketProcess{name: match[1], pid: pid})
		}
	}
	return socketListener{address: address, port: port, processes: processes}, nil
}

// parseLocalEndpoint reads the local address:port column of an ss row.
func parseLocalEndpoint(local string) (string, int, error) {
	colon := strings.LastIndexByte(local, ':')
	if colon < 0 || colon == len(local)-1 {
		return "", 0, errors.New("a socket line did not carry a local port")
	}
	port, err := strconv.Atoi(local[colon+1:])
	if err != nil || port < 1 {
		return "", 0, errors.New("a socket line carried a non-numeric local port")
	}
	address, err := normalizeSocketAddress(local[:colon])
	if err != nil {
		return "", 0, err
	}
	return address, port, nil
}

// normalizeSocketAddress canonicalises the local address of an ss row so the
// comparison preserves IP family and wildcard semantics.
func normalizeSocketAddress(raw string) (string, error) {
	host := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	if zoneAt := strings.IndexByte(host, '%'); zoneAt >= 0 {
		host = host[:zoneAt]
	}
	switch host {
	case "", "*":
		return "*", nil
	case "0.0.0.0":
		return "0.0.0.0", nil
	case "::":
		return "::", nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", errors.New("a socket line carried an unrecognized local address")
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), nil
	}
	return ip.To16().String(), nil
}

// commandReadFailure classifies a verification read that did not produce a
// usable reply as an unknown outcome, without echoing remote error text.
func commandReadFailure(step string, code int, err error) AppliedState {
	return AppliedState{Outcome: OutcomeUnknown, Reason: commandReadReason(step, code, err)}
}

func commandReadReason(step string, code int, err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ssh.ErrCommandTimeout):
		return "verification timed out while reading " + step
	case errors.Is(err, context.Canceled):
		return "verification was interrupted while reading " + step
	case err != nil:
		return "could not read " + step
	default:
		return fmt.Sprintf("%s failed with exit code %d", step, code)
	}
}
