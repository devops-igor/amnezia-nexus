package xray

import (
	"fmt"
	"strings"
)

// retainedRealityIdentity returns the primary (first) accepted server name and
// the dest a retained REALITY inbound carried before an SNI change, normalized
// so the managed inbound's old identity can be recognized.
func retainedRealityIdentity(reality map[string]any) (name, dest string) {
	if names, ok := reality["serverNames"].([]any); ok && len(names) > 0 {
		if first, ok := names[0].(string); ok {
			name = realityServerNameKey(first)
		}
	}
	if raw, ok := reality["dest"].(string); ok {
		dest = strings.TrimSpace(raw)
	}
	return name, dest
}

// retainedRealityServerNames returns every accepted SNI a retained REALITY
// inbound carries exactly as written. The whole set is read because the engine
// admits every name in it: a rewrite that looked at serverNames[0] alone would
// silently drop the listener's additional accepted names.
func retainedRealityServerNames(reality map[string]any) ([]any, bool) {
	names, ok := reality["serverNames"].([]any)
	if !ok {
		return nil, false
	}
	for _, entry := range names {
		name, ok := entry.(string)
		if !ok || realityServerNameKey(name) == "" {
			return nil, false
		}
	}
	return names, true
}

// retainedRealityFollowsPrimaryChange reports whether a retained REALITY
// inbound mirrors the managed inbound's old identity: its destination is the
// old destination and its primary (first) accepted name is the old server
// name. Additional accepted names are not part of the identity check — they
// are preserved as written when the listener follows the change.
func retainedRealityFollowsPrimaryChange(reality map[string]any, oldName, oldDest string) bool {
	if oldName == "" {
		return false
	}
	names, ok := retainedRealityServerNames(reality)
	if !ok || len(names) == 0 {
		return false
	}
	first, _ := names[0].(string)
	if realityServerNameKey(first) != oldName {
		return false
	}
	dest, ok := reality["dest"].(string)
	return ok && strings.TrimSpace(dest) == oldDest
}

// followRealityServerNames applies an explicit primary SNI change to a list of
// accepted names: the new name replaces the old primary name and every
// unrelated accepted name the listener carried is preserved exactly as
// written. A name equal to the new primary is the renamed entry, not an
// additional accepted name, so it is not duplicated.
func followRealityServerNames(raw []any, oldName, newName string) []any {
	names := []any{newName}
	seen := map[string]struct{}{realityServerNameKey(newName): {}}
	for _, entry := range raw {
		name, ok := entry.(string)
		if !ok {
			continue
		}
		key := realityServerNameKey(name)
		if key == "" || key == oldName {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		names = append(names, name)
	}
	return names
}

// syncMirroredRealityInbounds applies an explicit SNI change to every other
// REALITY listener that mirrored the managed inbound's old primary server name
// and dest, so no rendered listener is left dialing the previous origin. A
// listener that follows the change keeps every additional accepted name it
// carried: its serverNames are rewritten by replacing the old primary name,
// never replaced with a singleton. A listener that did not mirror both fields
// (or carries an unreadable accepted set) is left exactly as written and is
// refused by the preflight if it cannot be proved against the new target.
func syncMirroredRealityInbounds(inbounds []any, oldName, oldDest, newName, newDest string) {
	if oldName == "" {
		return
	}
	for _, raw := range inbounds[1:] {
		inbound, _ := raw.(map[string]any)
		stream, _ := inbound["streamSettings"].(map[string]any)
		reality, _ := stream["realitySettings"].(map[string]any)
		if reality == nil || !strings.EqualFold(strings.TrimSpace(fmt.Sprint(stream["security"])), "reality") {
			continue
		}
		if !retainedRealityFollowsPrimaryChange(reality, oldName, oldDest) {
			continue
		}
		accepted, _ := retainedRealityServerNames(reality)
		reality["serverNames"] = followRealityServerNames(accepted, oldName, newName)
		reality["dest"] = newDest
	}
}
