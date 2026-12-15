package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// RealityDialNetwork is the dial network the selected engine compiles for a
// REALITY listener. The deployment-host proof can measure only the networks
// listed here: tcp reaches both address families, tcp4 only IPv4 and tcp6 only
// IPv6. Any other configured dial network cannot be proved and is refused
// before the first upload rather than approximated.
type RealityDialNetwork string

const (
	RealityDialTCP  RealityDialNetwork = "tcp"
	RealityDialTCP4 RealityDialNetwork = "tcp4"
	RealityDialTCP6 RealityDialNetwork = "tcp6"
)

func (n RealityDialNetwork) isValid() bool {
	return n == RealityDialTCP || n == RealityDialTCP4 || n == RealityDialTCP6
}

func (n RealityDialNetwork) allowsIPv4() bool {
	return n == RealityDialTCP || n == RealityDialTCP4
}

func (n RealityDialNetwork) allowsIPv6() bool {
	return n == RealityDialTCP || n == RealityDialTCP6
}

// usable reports whether the resolved address is one this dial network can
// dial. Go's dialer refuses an address of another family, so the runtime can
// never reach it through this network.
func (n RealityDialNetwork) usable(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.To4() != nil {
		return n.allowsIPv4()
	}
	return n.allowsIPv6()
}

// requiredFamily names the address family the network needs at least one
// resolved address of for the configuration to reach the target at all.
func (n RealityDialNetwork) requiredFamily() string {
	switch n {
	case RealityDialTCP4:
		return "IPv4 (A)"
	case RealityDialTCP6:
		return "IPv6 (AAAA)"
	default:
		return "IPv4 or IPv6"
	}
}

// RealityEndpointScope is the effective endpoint set the deployment-host proof
// must measure for the configuration install applies: the target hostname and
// the dial network of every REALITY listener that dials it. The proof resolves
// the target on the deployment host, verifies only the resolved addresses
// those networks can dial, and refuses when a network has no resolved address
// it could use.
type RealityEndpointScope struct {
	Target   string
	Networks []RealityDialNetwork
}

// validate refuses a scope that names no dial network or a network this build
// cannot measure, so the proof never runs on an incomplete endpoint set.
func (s RealityEndpointScope) validate() error {
	if len(s.Networks) == 0 {
		return errors.New("no REALITY dial network was derived for the endpoint proof")
	}
	for _, network := range s.Networks {
		if !network.isValid() {
			return fmt.Errorf("dial network %q cannot be verified", string(network))
		}
	}
	return nil
}

func (s RealityEndpointScope) canDial(ip net.IP) bool {
	for _, network := range s.Networks {
		if network.usable(ip) {
			return true
		}
	}
	return false
}

// usableIPs returns the resolved addresses at least one listener network can
// dial, so verification covers every endpoint the runtime could use and none
// it cannot.
func (s RealityEndpointScope) usableIPs(ips []net.IP) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if s.canDial(ip) {
			out = append(out, ip)
		}
	}
	return out
}

// usableAddressStrings filters scan-evidence addresses to the same endpoint
// set the proof verifies, so the evidence comparison covers only addresses the
// runtime can dial.
func (s RealityEndpointScope) usableAddressStrings(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		ip := net.ParseIP(strings.TrimSpace(entry))
		if ip != nil && s.canDial(ip) {
			out = append(out, ip.String())
		}
	}
	return out
}

// requireUsable refuses when any listener's dial network has no resolved
// address it could use: such a configuration can never reach the revalidated
// target, and probing another family cannot prove it.
func (s RealityEndpointScope) requireUsable(ips []net.IP) error {
	for _, network := range s.Networks {
		usable := false
		for _, ip := range ips {
			if network.usable(ip) {
				usable = true
				break
			}
		}
		if !usable {
			return fmt.Errorf("the deployment host resolved no %s address the %s dial network can use%s",
				network.requiredFamily(), network, resolvedFamilyHint(ips))
		}
	}
	return nil
}

// resolvedFamilyHint describes the address families a resolution actually
// returned so a refusal names what was observed instead of only what was
// missing.
func resolvedFamilyHint(ips []net.IP) string {
	hasV4, hasV6 := false, false
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			hasV4 = true
		} else {
			hasV6 = true
		}
	}
	switch {
	case hasV4 && hasV6:
		return " (deployment host resolved IPv4 (A) and IPv6 (AAAA) addresses)"
	case hasV4:
		return " (deployment host resolved IPv4 (A) addresses only)"
	case hasV6:
		return " (deployment host resolved IPv6 (AAAA) addresses only)"
	default:
		return ""
	}
}

func (s RealityEndpointScope) describeNetworks() string {
	parts := make([]string, 0, len(s.Networks))
	for _, network := range s.Networks {
		parts = append(parts, string(network))
	}
	return strings.Join(parts, ", ")
}

// appliedRealityListener is one REALITY listener the selected engine compiles
// from the exact configuration bytes install applies: every SNI it accepts,
// the destination it dials and the dial network it uses under that engine's
// own builder semantics.
type appliedRealityListener struct {
	inbound     int
	serverNames []string
	dest        string
	network     RealityDialNetwork
}

// serverName is the listener's primary (first) accepted SNI: the name this
// listener presents and the one the deployment-host proof measures.
func (l appliedRealityListener) serverName() string {
	if len(l.serverNames) == 0 {
		return ""
	}
	return l.serverNames[0]
}

// appliedRealityListeners derives every REALITY listener the selected engine
// will serve from the configuration that install applies, reading each field
// the way that engine's config builder reads it. The applied bytes are the
// authority: nothing here reinterprets the retained config with a different
// reading, so the endpoint that is checked cannot drift from the endpoint the
// runtime serves.
//
// The modern engine (pinned v26.10.31, infra/conf/transport_security.go)
// replaces dest with realitySettings.target whenever the field is present —
// explicit JSON null is present bytes, replaces dest, and compiles to the
// localhost:0 dial — while the legacy engine (v1.8.24) has no target field and
// reads dest and its dial network type. Every retained REALITY inbound is
// returned because the engine selector decides what each of them dials.
func appliedRealityListeners(cfg *XrayConfig, profile EngineProfile) ([]appliedRealityListener, error) {
	if cfg == nil || len(cfg.Inbounds) == 0 {
		return nil, fmt.Errorf("%w: the applied configuration has no inbound to verify", ErrTargetRevalidation)
	}
	var listeners []appliedRealityListener
	for i, inbound := range cfg.Inbounds {
		listener, ok, err := deriveAppliedRealityListener(i, inbound, profile)
		if err != nil {
			return nil, err
		}
		if ok {
			listeners = append(listeners, listener)
		}
	}
	if len(listeners) == 0 {
		return nil, fmt.Errorf("%w: the applied configuration has no REALITY inbound to verify", ErrTargetRevalidation)
	}
	if listeners[0].inbound != 0 {
		return nil, fmt.Errorf("%w: the applied configuration's first inbound is not a REALITY listener", ErrTargetRevalidation)
	}
	return listeners, nil
}

// deriveAppliedRealityListener derives one inbound when it is a REALITY
// listener the selected engine serves, or reports that the inbound serves no
// REALITY dial.
func deriveAppliedRealityListener(index int, inbound XrayInbound, profile EngineProfile) (appliedRealityListener, bool, error) {
	stream := inbound.StreamSettings
	if !strings.EqualFold(stream.Security, "reality") {
		return appliedRealityListener{}, false, nil
	}
	reality := stream.RealitySettings
	dial, err := compileRealityDial(reality, profile)
	if err != nil {
		return appliedRealityListener{}, false, fmt.Errorf("%w: inbound %d: %v", ErrTargetRevalidation, index, err)
	}
	return appliedRealityListener{
		inbound:     index,
		serverNames: append([]string(nil), reality.ServerNames...),
		dest:        dial.destination,
		network:     dial.network,
	}, true, nil
}

// realityDial is the destination and dial network the selected engine's own
// config builder compiles for one REALITY inbound.
type realityDial struct {
	destination string
	network     RealityDialNetwork
}

// compileRealityDial derives one REALITY inbound's effective dial tuple — the
// destination it dials and the network it dials over — from the fields the
// selected engine's builder reads, in one place.
func compileRealityDial(reality XrayRealitySettings, profile EngineProfile) (realityDial, error) {
	if profile != EngineProfileModernPQ {
		return legacyRealityDial(reality)
	}
	return modernRealityDial(reality)
}

// legacyRealityDial reads the legacy builder's tuple: dest is the destination
// and type is the dial network the builder keeps as written.
func legacyRealityDial(reality XrayRealitySettings) (realityDial, error) {
	if strings.TrimSpace(reality.Dest) == "" {
		return realityDial{}, errors.New(`the legacy engine reads an empty "dest"`)
	}
	network, err := legacyRealityDialNetwork(reality.Type, reality.Dest)
	if err != nil {
		return realityDial{}, err
	}
	return realityDial{destination: reality.Dest, network: network}, nil
}

// legacyRealityDialNetwork is the dial network the legacy builder compiles:
// its configured type is kept and handed to Go's dialer, so a family-specific
// type decides which resolved addresses the runtime can ever use. An unset
// type becomes tcp unless the destination names a unix socket; a unix dial
// cannot be measured on a TCP endpoint and any unknown network is refused here
// rather than guessed.
func legacyRealityDialNetwork(configuredType, dest string) (RealityDialNetwork, error) {
	switch configuredType {
	case "":
		if strings.HasPrefix(dest, "/") || strings.HasPrefix(dest, "@") {
			return "", fmt.Errorf("destination %q needs a unix dial network the deployment host cannot measure", dest)
		}
		return RealityDialTCP, nil
	case string(RealityDialTCP), string(RealityDialTCP4), string(RealityDialTCP6):
		return RealityDialNetwork(configuredType), nil
	default:
		return "", fmt.Errorf("legacy realitySettings.type %q cannot be verified; only a tcp, tcp4 or tcp6 dial can be measured", configuredType)
	}
}

// modernRealityDial mirrors the modern builder's field semantics: target wins
// over dest whenever present, a bare port number becomes localhost:<port>, an
// explicit JSON null decodes as the zero port the engine compiles, and the
// compiled dial network is tcp.
func modernRealityDial(reality XrayRealitySettings) (realityDial, error) {
	raw, label, err := modernRealityDestinationSource(reality)
	if err != nil {
		return realityDial{}, err
	}
	dest, err := decodeModernRealityDestination(raw, label)
	if err != nil {
		return realityDial{}, err
	}
	dest, err = resolveModernDialType(reality.Type, dest, label)
	if err != nil {
		return realityDial{}, err
	}
	return realityDial{destination: dest, network: RealityDialTCP}, nil
}

// modernRealityDestinationSource selects the JSON destination value the modern
// builder reads: realitySettings.target whenever the field is present,
// otherwise dest. Presence is byte presence, so explicit JSON null is the
// value the builder uses rather than an omitted field.
func modernRealityDestinationSource(reality XrayRealitySettings) (json.RawMessage, string, error) {
	if len(reality.Target) > 0 {
		return reality.Target, "realitySettings.target " + strings.TrimSpace(string(reality.Target)), nil
	}
	if strings.TrimSpace(reality.Dest) == "" {
		return nil, "", errors.New(`the modern engine has neither "target" nor "dest" to dial`)
	}
	raw, _ := json.Marshal(reality.Dest)
	return raw, fmt.Sprintf("dest %q", reality.Dest), nil
}

// resolveModernDialType mirrors the modern builder's type derivation on the
// decoded destination: an explicit type is kept, and an unset type becomes
// "tcp" only for a host:port (or a port number, after the localhost prefix).
// A unix path or an explicit non-tcp type cannot be measured here.
func resolveModernDialType(configuredType, dest, label string) (string, error) {
	if configuredType != "" {
		if configuredType != "tcp" {
			return "", fmt.Errorf("realitySettings.type %q cannot be verified; only a tcp dial can be measured", configuredType)
		}
		return dest, nil
	}
	if strings.HasPrefix(dest, "@") || strings.HasPrefix(dest, "/") {
		return "", fmt.Errorf("%s is not a destination host:port the engine can dial over tcp", label)
	}
	if _, err := strconv.Atoi(dest); err == nil {
		dest = "localhost:" + dest
	}
	if _, _, err := net.SplitHostPort(dest); err != nil {
		return "", fmt.Errorf("%s is not a destination host:port the engine can dial", label)
	}
	return dest, nil
}

// decodeModernRealityDestination mirrors the modern builder's dest decoding:
// a JSON number decodes as a uint16 port, otherwise the value decodes as a
// string. JSON null decodes into the untouched zero uint16 without error,
// which is the engine's localhost:0 dial; malformed value shapes are refused
// here instead of silently becoming an empty destination.
func decodeModernRealityDestination(raw json.RawMessage, label string) (string, error) {
	var port uint16
	if err := json.Unmarshal(raw, &port); err == nil {
		return strconv.Itoa(int(port)), nil
	}
	var dest string
	if err := json.Unmarshal(raw, &dest); err != nil || dest == "" {
		return "", fmt.Errorf("%s is not a destination host:port or a port number", label)
	}
	return dest, nil
}

// normalizeRealityServerName trims surrounding space and a trailing root dot
// from one accepted SNI.
func normalizeRealityServerName(name string) string {
	return strings.TrimSuffix(strings.TrimSpace(name), ".")
}

// realityServerNameKey normalizes an accepted SNI into the case-insensitive
// set key the engine's membership check uses.
func realityServerNameKey(name string) string {
	return strings.ToLower(normalizeRealityServerName(name))
}

// validateAppliedRealityEndpoints derives the endpoint scope the proof must
// measure from every REALITY listener the selected engine serves from the
// applied configuration. Every listener must present the primary listener's
// SNI at the revalidated destination, so one deployment-host proof covers all
// of them; the scope carries every listener's compiled dial network so the
// proof verifies only the addresses those networks can use.
func validateAppliedRealityEndpoints(listeners []appliedRealityListener) (RealityEndpointScope, error) {
	primary := listeners[0]
	target := normalizeRealityServerName(primary.serverName())
	if target == "" {
		if strings.TrimSpace(primary.serverName()) == "" {
			return RealityEndpointScope{}, fmt.Errorf("%w: the applied configuration names no server_name on inbound %d, so the presented SNI cannot be verified",
				ErrTargetRevalidation, primary.inbound)
		}
		return RealityEndpointScope{}, fmt.Errorf("%w: no target hostname was selected", ErrTargetRevalidation)
	}
	scope := RealityEndpointScope{Target: target}
	for _, listener := range listeners {
		if err := validateAppliedRealityListener(listener, target); err != nil {
			return RealityEndpointScope{}, err
		}
		scope.Networks = appendUniqueDialNetwork(scope.Networks, listener.network)
	}
	return scope, nil
}

// appendUniqueDialNetwork records one listener's compiled dial network once.
func appendUniqueDialNetwork(networks []RealityDialNetwork, network RealityDialNetwork) []RealityDialNetwork {
	for _, existing := range networks {
		if existing == network {
			return networks
		}
	}
	return append(networks, network)
}

// validateAppliedRealityListener checks one REALITY listener of the applied
// configuration against the target the deployment host measured.
func validateAppliedRealityListener(listener appliedRealityListener, target string) error {
	name := normalizeRealityServerName(listener.serverName())
	if name == "" {
		return fmt.Errorf("%w: inbound %d names no server_name, so the presented SNI cannot be verified", ErrTargetRevalidation, listener.inbound)
	}
	if !strings.EqualFold(name, target) {
		return fmt.Errorf("%w: inbound %d presents SNI %q%s, not the revalidated target %q",
			ErrTargetRevalidation, listener.inbound, listener.serverName(), acceptedServerNameHint(listener.serverNames), target)
	}
	return validateAppliedRealityDestination(listener, target)
}

// validateAppliedRealityDestination checks the destination a listener dials
// and the dial network it uses against the endpoint the deployment host
// measured: the host must be the revalidated target and the port must be the
// measured 443, under a dial network this build can verify.
func validateAppliedRealityDestination(listener appliedRealityListener, target string) error {
	if !listener.network.isValid() {
		return fmt.Errorf("%w: inbound %d has no verifiable dial network", ErrTargetRevalidation, listener.inbound)
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(listener.dest))
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("%w: destination %q of inbound %d is not a dialable host:port",
			ErrTargetRevalidation, listener.dest, listener.inbound)
	}
	if !strings.EqualFold(strings.TrimSuffix(host, "."), target) {
		return fmt.Errorf("%w: inbound %d destination %q is not the revalidated target %q; the endpoint the runtime dials cannot be verified",
			ErrTargetRevalidation, listener.inbound, listener.dest, target)
	}
	if portNumber, err := strconv.Atoi(port); err != nil || portNumber != 443 {
		return fmt.Errorf("%w: inbound %d destination %q uses port %s; only the measured port 443 can be verified",
			ErrTargetRevalidation, listener.inbound, listener.dest, port)
	}
	return nil
}

// acceptedServerNameHint names every additional accepted SNI a listener
// carries beside its primary name, so a refusal names the accepted set the
// engine would actually admit.
func acceptedServerNameHint(names []string) string {
	if len(names) <= 1 {
		return ""
	}
	trimmed := make([]string, 0, len(names))
	for _, name := range names {
		trimmed = append(trimmed, strings.TrimSpace(name))
	}
	return fmt.Sprintf(" (accepted SNIs: %s)", strings.Join(trimmed, ", "))
}
