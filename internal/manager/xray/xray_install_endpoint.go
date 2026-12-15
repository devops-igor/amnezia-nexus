package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// appliedRealityListener is one REALITY listener the selected engine serves
// from the configuration install applies: the SNI it presents and the
// destination it dials under that engine's own builder semantics.
type appliedRealityListener struct {
	inbound    int
	serverName string
	dest       string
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
// reads only dest. Every retained REALITY inbound is returned because the
// engine selector decides what each of them dials.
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
	dest, err := realityDialDestination(reality, profile)
	if err != nil {
		return appliedRealityListener{}, false, fmt.Errorf("%w: inbound %d: %v", ErrTargetRevalidation, index, err)
	}
	name := ""
	if len(reality.ServerNames) > 0 {
		name = strings.TrimSpace(reality.ServerNames[0])
	}
	return appliedRealityListener{inbound: index, serverName: name, dest: dest}, true, nil
}

// realityDialDestination returns the destination the selected engine's config
// builder compiles for one REALITY inbound.
func realityDialDestination(reality XrayRealitySettings, profile EngineProfile) (string, error) {
	if profile != EngineProfileModernPQ {
		return legacyRealityDestination(reality.Dest)
	}
	return modernRealityDialDestination(reality)
}

// legacyRealityDestination is the destination the legacy builder reads: only
// its dest field, which must name something to dial.
func legacyRealityDestination(dest string) (string, error) {
	if strings.TrimSpace(dest) == "" {
		return "", errors.New(`the legacy engine reads an empty "dest"`)
	}
	return dest, nil
}

// modernRealityDialDestination mirrors the modern builder's field semantics:
// target wins over dest whenever present, a bare port number becomes
// localhost:<port>, an explicit JSON null decodes as the zero port the engine
// compiles, and only an empty or "tcp" dial type is verifiable here.
func modernRealityDialDestination(reality XrayRealitySettings) (string, error) {
	raw, label, err := modernRealityDestinationSource(reality)
	if err != nil {
		return "", err
	}
	dest, err := decodeModernRealityDestination(raw, label)
	if err != nil {
		return "", err
	}
	return resolveModernDialType(reality.Type, dest, label)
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

// validateAppliedRealityEndpoints refuses when any REALITY listener the
// selected engine serves from the applied configuration would dial a
// destination or present an SNI that the deployment-host revalidation does not
// measure. Revalidation resolves the primary listener's SNI on the deployment
// host and probes every resolved address on port 443 with that SNI, so every
// listener must present that same SNI and dial that same hostname on port 443.
// A retained destination that names a different host, a different port, an IP
// literal or no dialable host:port cannot be covered and is refused before any
// configuration change rather than rewritten.
func validateAppliedRealityEndpoints(listeners []appliedRealityListener) (string, error) {
	primary := listeners[0]
	target := strings.TrimSuffix(strings.TrimSpace(primary.serverName), ".")
	if target == "" {
		if strings.TrimSpace(primary.serverName) == "" {
			return "", fmt.Errorf("%w: the applied configuration names no server_name on inbound %d, so the presented SNI cannot be verified",
				ErrTargetRevalidation, primary.inbound)
		}
		return "", fmt.Errorf("%w: no target hostname was selected", ErrTargetRevalidation)
	}
	for _, listener := range listeners {
		if err := validateAppliedRealityListener(listener, target); err != nil {
			return "", err
		}
	}
	return target, nil
}

// validateAppliedRealityListener checks one REALITY listener of the applied
// configuration against the target the deployment host measured.
func validateAppliedRealityListener(listener appliedRealityListener, target string) error {
	name := strings.TrimSuffix(strings.TrimSpace(listener.serverName), ".")
	if name == "" {
		return fmt.Errorf("%w: inbound %d names no server_name, so the presented SNI cannot be verified", ErrTargetRevalidation, listener.inbound)
	}
	if !strings.EqualFold(name, target) {
		return fmt.Errorf("%w: inbound %d presents SNI %q, not the revalidated target %q",
			ErrTargetRevalidation, listener.inbound, listener.serverName, target)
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
