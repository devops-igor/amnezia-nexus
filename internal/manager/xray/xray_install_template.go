package xray

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// managedCompanionPort is the companion port RenderXrayConfig gives the managed
// companion listener beside the primary listener when the primary does not use
// it. It must stay below the kernel's default ephemeral port range
// (32768-60999 on Linux): the listener is rendered on a deployment host whose
// ordinary outbound sockets draw from that range, and a socket already holding
// the port makes Xray's wildcard bind fail with "address already in use" before
// readiness can succeed.
//
// 54321 sat inside that range, so an ordinary host socket could own the port
// before the container started; it remains recognized in a retained template so
// existing installations stay updatable, and the next install migrates them to
// a safe port without moving the primary listener.
const managedCompanionPort = 24443

// alternateManagedCompanionPort is the safe companion port rendered when the
// effective primary listener itself uses managedCompanionPort, so the rendered
// pair always has two distinct ports outside the ephemeral range.
const alternateManagedCompanionPort = 24444

// legacyManagedCompanionPort is the companion port earlier releases rendered.
// It is accepted only so a retained managed template stays recognizable and is
// rewritten to the safe companion port expected beside its primary when the
// configuration is rendered.
const legacyManagedCompanionPort = 54321

// managedCompanionPortFor returns the safe companion port rendered beside
// primary: the default companion port, or the alternate one when primary
// already occupies the default. The result always differs from primary.
func managedCompanionPortFor(primary int) int {
	if primary == managedCompanionPort {
		return alternateManagedCompanionPort
	}
	return managedCompanionPort
}

// unsupportedConfigRefusal reports that a retained configuration is not the
// complete known managed template. It names the unsupported part, states that
// nothing was changed and directs the operator to keep the existing service or
// explicitly recreate it as managed, because selecting another hostname cannot
// make an unsupported configuration verifiable.
func unsupportedConfigRefusal(reason string) error {
	return fmt.Errorf("%w: unsupported retained Xray configuration: %s. Nothing was changed. Keep the existing service, or explicitly recreate the target as a managed VLESS/REALITY installation; choosing another hostname cannot bypass this refusal",
		ErrTargetRevalidation, reason)
}

// installRequest is the operator request as resolved by parseXrayInstallOptions:
// the requested port, server name and flow with the flags that say whether the
// operator supplied them.
type installRequest struct {
	port          int
	hasPort       bool
	serverName    string
	hasServerName bool
	flow          string
	hasFlow       bool
	// engineProfile is the profile the configuration is installed for; the
	// selected target is revalidated under this same profile.
	engineProfile string
}

// existingInstallState is what Install observed before any rewrite: whether the
// config file exists, its exact bytes when it does, and the config directory's
// entries.
type existingInstallState struct {
	exists     bool
	raw        []byte
	dirEntries []string
}

// installPlan is the exact configuration install will upload together with the
// probe tuple derived from those same bytes.
type installPlan struct {
	cfgBytes      []byte
	existingBytes []byte
	portPrimary   int
	serverName    string
	flow          string
	clients       []XrayClient
	pubB64        string
	shortID       string
	scope         RealityEndpointScope
}

// buildInstallPlan admits the current state and derives the configuration bytes
// and probe tuple from the same managed inputs. A fresh install and the complete
// known managed template are accepted; anything else is refused before any
// rewrite.
func buildInstallPlan(state existingInstallState, req installRequest, server *models.Server) (installPlan, error) {
	if err := requireConfigPathAgreement(state); err != nil {
		return installPlan{}, err
	}
	if err := refuseConfigDirInputs(state.dirEntries); err != nil {
		return installPlan{}, err
	}
	plan, err := admitInstallPlan(state, req, server)
	if err != nil {
		return installPlan{}, err
	}
	plan.scope.EngineProfile = req.engineProfile
	return plan, nil
}

func admitInstallPlan(state existingInstallState, req installRequest, server *models.Server) (installPlan, error) {
	if !state.exists {
		return buildFreshInstallPlan(req)
	}
	if strings.TrimSpace(string(state.raw)) == "" {
		return installPlan{}, unsupportedConfigRefusal("the existing xray configuration is empty or unreadable")
	}
	template, err := parseManagedTemplate(state.raw)
	if err != nil {
		return installPlan{}, unsupportedConfigRefusal(err.Error())
	}
	return buildManagedInstallPlan(template, state.raw, req, server)
}

// requireConfigPathAgreement refuses a retained state whose directory listing
// and file observation disagree. A config.json entry that cannot be resolved
// (a dangling link during a restore or volume move) is not a fresh install: its
// bytes cannot be read and a replacement would overwrite the recoverable path.
// A config file observed without its directory entry is equally ambiguous.
func requireConfigPathAgreement(state existingInstallState) error {
	listed := containsDirEntry(state.dirEntries, "config.json")
	if listed == state.exists {
		return nil
	}
	if listed {
		return unsupportedConfigRefusal(fmt.Sprintf("the config path %s is listed in %s but no usable file could be observed", XrayConfigPath, XrayConfigDir))
	}
	return unsupportedConfigRefusal(fmt.Sprintf("the config path %s could be observed but is not listed in %s", XrayConfigPath, XrayConfigDir))
}

// containsDirEntry reports whether a config-directory listing names name.
func containsDirEntry(entries []string, name string) bool {
	for _, entry := range entries {
		if entry == name {
			return true
		}
	}
	return false
}

// refuseConfigDirInputs rejects any file in the mounted config directory other
// than config.json. The panel mounts that directory into both the legacy and
// the modern engine; an extra file is an active config input (the modern
// engine's default confdir loads every config file in it), so an installation
// carrying one is not the known managed template.
func refuseConfigDirInputs(entries []string) error {
	var extras []string
	for _, entry := range entries {
		if entry == "" || entry == "config.json" {
			continue
		}
		extras = append(extras, entry)
	}
	if len(extras) == 0 {
		return nil
	}
	sort.Strings(extras)
	for i := range extras {
		extras[i] = fmt.Sprintf("%q", extras[i])
	}
	return unsupportedConfigRefusal(fmt.Sprintf("config directory %s contains unsupported active config input %s; the managed template uses only config.json",
		XrayConfigDir, strings.Join(extras, ", ")))
}

// buildFreshInstallPlan renders the managed template for a fresh install from
// one generated REALITY identity.
func buildFreshInstallPlan(req installRequest) (installPlan, error) {
	privB64, _, err := GenerateRealityKeypair()
	if err != nil {
		return installPlan{}, fmt.Errorf("generate reality keypair: %w", err)
	}
	shortID, err := GenerateShortID()
	if err != nil {
		return installPlan{}, fmt.Errorf("generate short ID: %w", err)
	}
	portPrimary := req.port
	if portPrimary <= 0 {
		portPrimary = 443
	}
	serverName := req.serverName
	if serverName == "" {
		serverName = "gateway.icloud.com"
	}
	rendered, err := RenderXrayConfig(portPrimary, managedCompanionPortFor(portPrimary), serverName, managedRealityDestination(serverName), privB64, []string{shortID}, []XrayClient{})
	if err != nil {
		return installPlan{}, fmt.Errorf("render xray config: %w", err)
	}
	return planFromManagedBytes(rendered, nil, req.flow)
}

// buildManagedInstallPlan applies the operator's requested retarget to the
// admitted managed template. Unchanged requests keep the exact retained bytes,
// except that a retained template still naming the legacy companion port is
// rendered once with the current port; a port or SNI change rewrites both
// listeners from the same managed inputs and preserves both listeners' clients,
// keys, short IDs and unrelated settings.
func buildManagedInstallPlan(template XrayConfig, retained []byte, req installRequest, server *models.Server) (installPlan, error) {
	primary := template.Inbounds[0]
	flow := req.flow
	if !req.hasFlow {
		flow = resolveExistingFlow(primary, server, flow)
	}
	portChanged, err := applyManagedPort(&template, req)
	if err != nil {
		return installPlan{}, err
	}
	sniChanged, err := applyManagedServerName(&template, req)
	if err != nil {
		return installPlan{}, err
	}
	destChanged := applyManagedDestination(&template)
	flowChanged := applyManagedFlow(&template, req.flow, req.hasFlow)
	companionMigrated := migrateManagedCompanionPort(&template)
	cfgBytes := retained
	changes := []bool{portChanged, sniChanged, destChanged, flowChanged, companionMigrated}
	if slices.Contains(changes, true) {
		marshaled, err := json.MarshalIndent(template, "", "  ")
		if err != nil {
			return installPlan{}, fmt.Errorf("render managed xray config: %w", err)
		}
		cfgBytes = marshaled
	}
	return planFromManagedBytes(cfgBytes, retained, flow)
}

// migrateManagedCompanionPort rewrites a retained template's companion port to
// the safe port expected beside the effective primary listener: the default
// companion port, or the alternate one when the primary itself uses the
// default. A retained template naming the legacy 54321 companion therefore
// leaves the kernel's ephemeral port range on its next install, while a
// retained primary on the default companion port keeps its port.
func migrateManagedCompanionPort(template *XrayConfig) bool {
	want := managedCompanionPortFor(template.Inbounds[0].Port)
	if template.Inbounds[1].Port == want {
		return false
	}
	template.Inbounds[1].Port = want
	return true
}

// applyManagedPort applies an explicitly requested primary listen port. The
// companion port is rewritten beside the resulting primary, so any valid
// listening port is accepted without colliding with its companion.
func applyManagedPort(template *XrayConfig, req installRequest) (bool, error) {
	primary := template.Inbounds[0]
	if !req.hasPort || req.port == primary.Port {
		return false, nil
	}
	if req.port <= 0 || req.port > 65535 {
		return false, unsupportedConfigRefusal(fmt.Sprintf("requested port %d is not a listening port", req.port))
	}
	template.Inbounds[0].Port = req.port
	return true, nil
}

// applyManagedServerName applies an explicitly selected SNI to both managed
// listeners: every accepted name becomes the new single SNI. The managed
// destination is rewritten from that same selected identity by
// applyManagedDestination.
func applyManagedServerName(template *XrayConfig, req installRequest) (bool, error) {
	realities := []*XrayRealitySettings{
		&template.Inbounds[0].StreamSettings.RealitySettings,
		&template.Inbounds[1].StreamSettings.RealitySettings,
	}
	if !req.hasServerName || req.serverName == realities[0].ServerNames[0] {
		return false, nil
	}
	if strings.TrimSpace(req.serverName) == "" {
		return false, unsupportedConfigRefusal("the selected hostname is empty")
	}
	for _, reality := range realities {
		reality.ServerNames = []string{req.serverName}
	}
	return true, nil
}

// managedRealityDestination returns the managed REALITY destination for one
// selected SNI: port 443 on the absolute (root-dot) DNS identity the deployment
// preflight proves. The SNI/serverNames stay as selected; only the dialed host
// carries the root label, so a runtime resolver with a search suffix and ndots
// cannot substitute a suffix-expanded name for the proved one.
func managedRealityDestination(serverName string) string {
	return net.JoinHostPort(scanner.AbsoluteQueriedDNSName(serverName), "443")
}

// applyManagedDestination rewrites both managed listeners' destination from
// their single selected SNI to the absolute (root-dot) identity preflight
// proves. A changed result includes migrating a retained relative destination;
// unchanged bytes are kept only when both destinations already carry it.
func applyManagedDestination(template *XrayConfig) bool {
	dest := managedRealityDestination(template.Inbounds[0].StreamSettings.RealitySettings.ServerNames[0])
	changed := false
	for i := range template.Inbounds {
		reality := &template.Inbounds[i].StreamSettings.RealitySettings
		if reality.Dest != dest {
			reality.Dest = dest
			changed = true
		}
	}
	return changed
}

// applyManagedFlow applies an explicitly requested flow to the managed
// listener's clients, preserving every client record and leaving the companion
// listener's clients as written.
func applyManagedFlow(template *XrayConfig, flow string, hasFlow bool) bool {
	if !hasFlow {
		return false
	}
	changed := false
	clients := template.Inbounds[0].Settings.Clients
	for i := range clients {
		if clients[i].Flow != flow {
			clients[i].Flow = flow
			changed = true
		}
	}
	template.Inbounds[0].Settings.Clients = clients
	return changed
}

// planFromManagedBytes derives the upload bytes and probe tuple from the exact
// managed bytes install will apply: one SNI, plain TCP to that host on port
// 443, no PROXY framing. It re-parses the bytes so the checked tuple cannot
// drift from the uploaded configuration.
func planFromManagedBytes(cfgBytes, existingBytes []byte, flow string) (installPlan, error) {
	parsed, err := parseManagedTemplate(cfgBytes)
	if err != nil {
		return installPlan{}, fmt.Errorf("%w: the managed configuration could not be verified: %v", ErrTargetRevalidation, err)
	}
	inbound := parsed.Inbounds[0]
	reality := inbound.StreamSettings.RealitySettings
	serverName := reality.ServerNames[0]
	wantDest := net.JoinHostPort(scanner.AbsoluteQueriedDNSName(serverName), "443")
	for i := range parsed.Inbounds {
		gotDest := parsed.Inbounds[i].StreamSettings.RealitySettings.Dest
		if gotDest != wantDest {
			return installPlan{}, fmt.Errorf("%w: managed listener %d destination %q is not the absolute identity %q proved for the selected SNI %q",
				ErrTargetRevalidation, i, gotDest, wantDest, serverName)
		}
	}
	pubB64, err := DerivePublicKey(reality.PrivateKey)
	if err != nil {
		return installPlan{}, fmt.Errorf("%w: derive public key from the managed configuration: %v", ErrTargetRevalidation, err)
	}
	shortID := ""
	if len(reality.ShortIDs) > 0 {
		shortID = reality.ShortIDs[0]
	}
	return installPlan{
		cfgBytes:      cfgBytes,
		existingBytes: existingBytes,
		portPrimary:   inbound.Port,
		serverName:    serverName,
		flow:          flow,
		clients:       inbound.Settings.Clients,
		pubB64:        pubB64,
		shortID:       shortID,
		scope:         RealityEndpointScope{Target: serverName},
	}, nil
}

// resolveExistingFlow keeps the previous flow resolution for a repair that does
// not supply a flow: the server's recorded flow, then the managed listener's
// first client flow, then the caller's fallback.
func resolveExistingFlow(inbound XrayInbound, server *models.Server, fallback string) string {
	if server != nil && server.Protocols != nil {
		if vMeta, ok := server.Protocols[models.ProtocolVLESS].(map[string]any); ok {
			if fl, ok := vMeta["flow"].(string); ok {
				return fl
			}
		}
	}
	if len(inbound.Settings.Clients) > 0 {
		return inbound.Settings.Clients[0].Flow
	}
	return fallback
}

// parseManagedTemplate recognizes the complete known managed template emitted
// by RenderXrayConfig: the managed listener and its high-port companion, with
// the full field set of the managed schema. Unknown or duplicate fields, extra
// listeners, a missing companion, aliases and framing settings are refused.
func parseManagedTemplate(data []byte) (XrayConfig, error) {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return XrayConfig{}, err
	}
	top, err := decodeJSONObject(data, "configuration")
	if err != nil {
		return XrayConfig{}, err
	}
	if err := requireObjectFields(top, "configuration", []string{"log", "inbounds", "outbounds"}, nil); err != nil {
		return XrayConfig{}, err
	}
	logLevel, err := parseManagedLog(top["log"])
	if err != nil {
		return XrayConfig{}, err
	}
	inbounds, err := parseManagedInbounds(top["inbounds"])
	if err != nil {
		return XrayConfig{}, err
	}
	outbounds, err := parseManagedOutbounds(top["outbounds"])
	if err != nil {
		return XrayConfig{}, err
	}
	return XrayConfig{
		Log:       XrayLog{LogLevel: logLevel},
		Inbounds:  inbounds,
		Outbounds: outbounds,
	}, nil
}

// parseManagedInbounds decodes exactly the managed listener and its high-port
// companion and binds them as one identity.
func parseManagedInbounds(raw json.RawMessage) ([]XrayInbound, error) {
	items, err := decodeJSONArray(raw, "inbounds")
	if err != nil {
		return nil, err
	}
	if len(items) != 2 {
		return nil, fmt.Errorf("inbounds has %d listeners; the managed template has exactly the managed listener and its high-port companion", len(items))
	}
	inbounds := make([]XrayInbound, 0, 2)
	for i, item := range items {
		inbound, err := parseManagedInbound(item, fmt.Sprintf("inbounds[%d]", i))
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, inbound)
	}
	if err := validateManagedPair(inbounds[0], inbounds[1]); err != nil {
		return nil, err
	}
	return inbounds, nil
}

func parseManagedLog(raw json.RawMessage) (string, error) {
	obj, err := decodeJSONObject(raw, "log")
	if err != nil {
		return "", err
	}
	if err := requireObjectFields(obj, "log", []string{"loglevel"}, nil); err != nil {
		return "", err
	}
	level, err := decodeJSONString(obj["loglevel"], "log.loglevel")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(level) == "" {
		return "", errors.New("log.loglevel is empty; the managed template carries a log level")
	}
	return level, nil
}

func parseManagedOutbounds(raw json.RawMessage) ([]XrayOutbound, error) {
	items, err := decodeJSONArray(raw, "outbounds")
	if err != nil {
		return nil, err
	}
	if len(items) != 1 {
		return nil, fmt.Errorf("outbounds has %d entries; the managed template has exactly one freedom outbound", len(items))
	}
	obj, err := decodeJSONObject(items[0], "outbounds[0]")
	if err != nil {
		return nil, err
	}
	if err := requireObjectFields(obj, "outbounds[0]", []string{"protocol", "tag"}, nil); err != nil {
		return nil, err
	}
	protocol, err := decodeRequiredString(obj["protocol"], "outbounds[0].protocol", "freedom", "freedom outbound")
	if err != nil {
		return nil, err
	}
	tag, err := decodeJSONString(obj["tag"], "outbounds[0].tag")
	if err != nil {
		return nil, err
	}
	return []XrayOutbound{{Protocol: protocol, Tag: tag}}, nil
}

func parseManagedInbound(raw json.RawMessage, path string) (XrayInbound, error) {
	obj, err := decodeJSONObject(raw, path)
	if err != nil {
		return XrayInbound{}, err
	}
	if err := requireObjectFields(obj, path, []string{"port", "protocol", "settings", "streamSettings"}, nil); err != nil {
		return XrayInbound{}, err
	}
	port, err := parseManagedPort(obj["port"], path+".port")
	if err != nil {
		return XrayInbound{}, err
	}
	protocol, err := decodeRequiredString(obj["protocol"], path+".protocol", "vless", "vless listener")
	if err != nil {
		return XrayInbound{}, err
	}
	settings, err := parseManagedSettings(obj["settings"], path+".settings")
	if err != nil {
		return XrayInbound{}, err
	}
	stream, err := parseManagedStreamSettings(obj["streamSettings"], path+".streamSettings")
	if err != nil {
		return XrayInbound{}, err
	}
	return XrayInbound{Port: port, Protocol: protocol, Settings: settings, StreamSettings: stream}, nil
}

func parseManagedPort(raw json.RawMessage, path string) (int, error) {
	port, err := decodeJSONInt(raw, path)
	if err != nil {
		return 0, err
	}
	if port <= 0 || port > 65535 {
		return 0, fmt.Errorf("%s %d is not a listening port", path, port)
	}
	return port, nil
}

func parseManagedSettings(raw json.RawMessage, path string) (XrayInboundSettings, error) {
	obj, err := decodeJSONObject(raw, path)
	if err != nil {
		return XrayInboundSettings{}, err
	}
	if err := requireObjectFields(obj, path, []string{"clients", "decryption"}, nil); err != nil {
		return XrayInboundSettings{}, err
	}
	decryption, err := decodeRequiredString(obj["decryption"], path+".decryption", "none", "REALITY decryption")
	if err != nil {
		return XrayInboundSettings{}, err
	}
	items, err := decodeJSONArray(obj["clients"], path+".clients")
	if err != nil {
		return XrayInboundSettings{}, err
	}
	clients := make([]XrayClient, 0, len(items))
	for i, item := range items {
		client, err := parseManagedClient(item, fmt.Sprintf("%s.clients[%d]", path, i))
		if err != nil {
			return XrayInboundSettings{}, err
		}
		clients = append(clients, client)
	}
	return XrayInboundSettings{Clients: clients, Decryption: decryption}, nil
}

func parseManagedClient(raw json.RawMessage, path string) (XrayClient, error) {
	obj, err := decodeJSONObject(raw, path)
	if err != nil {
		return XrayClient{}, err
	}
	if err := requireObjectFields(obj, path, []string{"id"}, []string{"flow", "email"}); err != nil {
		return XrayClient{}, err
	}
	id, err := decodeJSONString(obj["id"], path+".id")
	if err != nil {
		return XrayClient{}, err
	}
	if strings.TrimSpace(id) == "" {
		return XrayClient{}, fmt.Errorf("%s.id is empty; the managed listener names each client", path)
	}
	client := XrayClient{ID: id}
	if rawFlow, ok := obj["flow"]; ok {
		if client.Flow, err = decodeJSONString(rawFlow, path+".flow"); err != nil {
			return XrayClient{}, err
		}
	}
	if rawEmail, ok := obj["email"]; ok {
		if client.Email, err = decodeJSONString(rawEmail, path+".email"); err != nil {
			return XrayClient{}, err
		}
	}
	return client, nil
}

func parseManagedStreamSettings(raw json.RawMessage, path string) (XrayStreamSettings, error) {
	obj, err := decodeJSONObject(raw, path)
	if err != nil {
		return XrayStreamSettings{}, err
	}
	if err := requireObjectFields(obj, path, []string{"network", "security", "realitySettings"}, nil); err != nil {
		return XrayStreamSettings{}, err
	}
	network, err := decodeRequiredString(obj["network"], path+".network", "tcp", "plain tcp transport")
	if err != nil {
		return XrayStreamSettings{}, err
	}
	security, err := decodeRequiredString(obj["security"], path+".security", "reality", "reality security")
	if err != nil {
		return XrayStreamSettings{}, err
	}
	reality, err := parseManagedRealitySettings(obj["realitySettings"], path+".realitySettings")
	if err != nil {
		return XrayStreamSettings{}, err
	}
	return XrayStreamSettings{Network: network, Security: security, RealitySettings: reality}, nil
}

func parseManagedRealitySettings(raw json.RawMessage, path string) (XrayRealitySettings, error) {
	obj, err := decodeJSONObject(raw, path)
	if err != nil {
		return XrayRealitySettings{}, err
	}
	if err := requireObjectFields(obj, path, []string{"show", "dest", "xver", "serverNames", "privateKey", "shortIds"}, nil); err != nil {
		return XrayRealitySettings{}, err
	}
	show, err := decodeJSONBool(obj["show"], path+".show")
	if err != nil {
		return XrayRealitySettings{}, err
	}
	xver, err := parseRealityXver(obj["xver"], path+".xver")
	if err != nil {
		return XrayRealitySettings{}, err
	}
	serverName, err := parseRealityServerName(obj["serverNames"], path+".serverNames")
	if err != nil {
		return XrayRealitySettings{}, err
	}
	dest, err := parseRealityDestination(obj["dest"], path+".dest", serverName)
	if err != nil {
		return XrayRealitySettings{}, err
	}
	privateKey, err := parseRealityPrivateKey(obj["privateKey"], path+".privateKey")
	if err != nil {
		return XrayRealitySettings{}, err
	}
	shortIDs, err := parseRealityShortIDs(obj["shortIds"], path+".shortIds")
	if err != nil {
		return XrayRealitySettings{}, err
	}
	return XrayRealitySettings{
		Show:        show,
		Dest:        dest,
		Xver:        xver,
		ServerNames: []string{serverName},
		PrivateKey:  privateKey,
		ShortIDs:    shortIDs,
	}, nil
}

func parseRealityXver(raw json.RawMessage, path string) (int, error) {
	xver, err := decodeJSONInt(raw, path)
	if err != nil {
		return 0, err
	}
	if xver != 0 {
		return 0, fmt.Errorf("%s %d is not the managed unframed origin (0)", path, xver)
	}
	return xver, nil
}

func parseRealityServerName(raw json.RawMessage, path string) (string, error) {
	items, err := decodeJSONArray(raw, path)
	if err != nil {
		return "", err
	}
	if len(items) != 1 {
		return "", fmt.Errorf("%s has %d entries; the managed template accepts exactly one SNI", path, len(items))
	}
	serverName, err := decodeJSONString(items[0], path+"[0]")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(serverName) == "" {
		return "", fmt.Errorf("%s[0] is empty", path)
	}
	return serverName, nil
}

// parseRealityDestination accepts the managed destination only for the selected
// SNI: the absolute (root-dot) identity this build writes, or the bare relative
// destination earlier builds retained, which the install plan upgrades before
// any write so a runtime resolver cannot search-expand it.
func parseRealityDestination(raw json.RawMessage, path, serverName string) (string, error) {
	dest, err := decodeJSONString(raw, path)
	if err != nil {
		return "", err
	}
	absolute := managedRealityDestination(serverName)
	legacyRelative := net.JoinHostPort(serverName, "443")
	if dest != absolute && dest != legacyRelative {
		return "", fmt.Errorf("%s %q is not the managed destination %q for the selected SNI %q", path, dest, absolute, serverName)
	}
	return dest, nil
}

func parseRealityPrivateKey(raw json.RawMessage, path string) (string, error) {
	privateKey, err := decodeJSONString(raw, path)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(privateKey) == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	if _, err := DerivePublicKey(privateKey); err != nil {
		return "", fmt.Errorf("%s is not a valid REALITY private key", path)
	}
	return privateKey, nil
}

func parseRealityShortIDs(raw json.RawMessage, path string) ([]string, error) {
	items, err := decodeJSONArray(raw, path)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%s is empty; the managed template carries at least one short ID", path)
	}
	shortIDs := make([]string, 0, len(items))
	for i, item := range items {
		idPath := fmt.Sprintf("%s[%d]", path, i)
		id, err := decodeJSONString(item, idPath)
		if err != nil {
			return nil, err
		}
		if len(id) > 16 || len(id)%2 != 0 {
			return nil, fmt.Errorf("%s %q must be even-length hex with at most 16 characters", idPath, id)
		}
		if _, err := hex.DecodeString(id); err != nil {
			return nil, fmt.Errorf("%s %q is not hexadecimal", idPath, id)
		}
		shortIDs = append(shortIDs, id)
	}
	return shortIDs, nil
}

// validateManagedPair checks that the two inbounds are the known managed pair:
// the primary listener plus its identified high-port companion with the same
// identity (SNI, destination, key, short IDs) and mirrored client IDs.
func validateManagedPair(primary, companion XrayInbound) error {
	if err := validateCompanionPort(primary.Port, companion.Port); err != nil {
		return err
	}
	if err := validateMirroredReality(primary.StreamSettings.RealitySettings, companion.StreamSettings.RealitySettings); err != nil {
		return err
	}
	return validateMirroredClients(primary.Settings.Clients, companion.Settings.Clients)
}

// validateCompanionPort admits a retained pair: the companion is either the
// legacy port earlier releases rendered or the canonical safe companion for
// this primary, and the two listeners always use distinct ports. The primary
// is otherwise accepted as retained, including when it uses the default
// companion port itself.
func validateCompanionPort(primaryPort, companionPort int) error {
	if companionPort == primaryPort {
		return fmt.Errorf("inbounds[1].port %d duplicates the managed listener port %d", companionPort, primaryPort)
	}
	if companionPort == legacyManagedCompanionPort {
		return nil
	}
	wantCompanion := managedCompanionPortFor(primaryPort)
	if companionPort != wantCompanion {
		return fmt.Errorf("inbounds[1].port %d is not the managed high-port companion %d", companionPort, wantCompanion)
	}
	return nil
}

func validateMirroredReality(primary, companion XrayRealitySettings) error {
	if primary.ServerNames[0] != companion.ServerNames[0] {
		return fmt.Errorf("inbounds[1].streamSettings.realitySettings.serverNames %q does not mirror the managed listener's %q",
			companion.ServerNames[0], primary.ServerNames[0])
	}
	if primary.Dest != companion.Dest {
		return fmt.Errorf("inbounds[1].streamSettings.realitySettings.dest %q does not mirror the managed listener's %q",
			companion.Dest, primary.Dest)
	}
	if primary.PrivateKey != companion.PrivateKey {
		return errors.New("inbounds[1].streamSettings.realitySettings.privateKey does not mirror the managed listener's key")
	}
	if !equalStringSlices(primary.ShortIDs, companion.ShortIDs) {
		return errors.New("inbounds[1].streamSettings.realitySettings.shortIds does not mirror the managed listener's short IDs")
	}
	return nil
}

func validateMirroredClients(primary, companion []XrayClient) error {
	if len(primary) != len(companion) {
		return fmt.Errorf("inbounds[1].settings.clients has %d entries and does not mirror the managed listener's %d",
			len(companion), len(primary))
	}
	for i := range primary {
		if primary[i].ID != companion[i].ID {
			return fmt.Errorf("inbounds[1].settings.clients[%d].id does not mirror the managed listener's client id", i)
		}
	}
	return nil
}

// rejectDuplicateJSONKeys refuses any JSON object that names a field twice.
// encoding/json accepts duplicates by letting the last one win, which would let
// a retained configuration carry a second value the recognizer never saw.
func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSONValue(dec, "configuration"); err != nil {
		return fmt.Errorf("configuration is not valid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("configuration is not valid JSON: trailing data")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder, path string) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return walkJSONObject(dec, path)
	case '[':
		return walkJSONArray(dec, path)
	default:
		return fmt.Errorf("%s has unexpected delimiter %q", path, delim)
	}
}

func walkJSONObject(dec *json.Decoder, path string) error {
	seen := make(map[string]struct{})
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok {
			return fmt.Errorf("%s has a non-string object key", path)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%s names field %q more than once", path, key)
		}
		seen[key] = struct{}{}
		if err := walkJSONValue(dec, path+"."+key); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func walkJSONArray(dec *json.Decoder, path string) error {
	index := 0
	for dec.More() {
		if err := walkJSONValue(dec, fmt.Sprintf("%s[%d]", path, index)); err != nil {
			return err
		}
		index++
	}
	_, err := dec.Token()
	return err
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func decodeJSONObject(raw json.RawMessage, path string) (map[string]json.RawMessage, error) {
	if isJSONNull(raw) {
		return nil, fmt.Errorf("%s is null, not a JSON object", path)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, fmt.Errorf("%s is not a JSON object", path)
	}
	return obj, nil
}

func decodeJSONArray(raw json.RawMessage, path string) ([]json.RawMessage, error) {
	if isJSONNull(raw) {
		return nil, fmt.Errorf("%s is null, not a JSON array", path)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil || items == nil {
		return nil, fmt.Errorf("%s is not a JSON array", path)
	}
	return items, nil
}

func decodeJSONString(raw json.RawMessage, path string) (string, error) {
	if isJSONNull(raw) {
		return "", fmt.Errorf("%s is null, not a string", path)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("%s is not a string", path)
	}
	return value, nil
}

func decodeRequiredString(raw json.RawMessage, path, want, description string) (string, error) {
	value, err := decodeJSONString(raw, path)
	if err != nil {
		return "", err
	}
	if value != want {
		return "", fmt.Errorf("%s %q is not the managed %s", path, value, description)
	}
	return value, nil
}

func decodeJSONInt(raw json.RawMessage, path string) (int, error) {
	if isJSONNull(raw) {
		return 0, fmt.Errorf("%s is null, not a number", path)
	}
	var value int
	if err := json.Unmarshal(raw, &value); err != nil {
		return 0, fmt.Errorf("%s is not an integer", path)
	}
	return value, nil
}

func decodeJSONBool(raw json.RawMessage, path string) (bool, error) {
	if isJSONNull(raw) {
		return false, fmt.Errorf("%s is null, not a boolean", path)
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false, fmt.Errorf("%s is not a boolean", path)
	}
	return value, nil
}

// requireObjectFields enforces the managed schema for one object: every listed
// required field must be present, every listed optional field may be present,
// and any other field is refused with its full path.
func requireObjectFields(obj map[string]json.RawMessage, path string, required, optional []string) error {
	allowed := make(map[string]struct{}, len(required)+len(optional))
	for _, key := range required {
		allowed[key] = struct{}{}
	}
	for _, key := range optional {
		allowed[key] = struct{}{}
	}
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("%s.%s is not part of the managed template", path, key)
		}
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("%s.%s is missing from the managed template", path, key)
		}
	}
	return nil
}

func normalizeRealityServerName(name string) string {
	return strings.TrimSuffix(strings.TrimSpace(name), ".")
}
