package xray

import (
	"fmt"
	"strings"
)

// retainedRealityIdentity returns the first server name and the dest a retained
// REALITY inbound carried before an SNI change, normalized so a listener that
// mirrored the managed inbound can be recognized.
func retainedRealityIdentity(reality map[string]any) (name, dest string) {
	if names, ok := reality["serverNames"].([]any); ok && len(names) > 0 {
		if first, ok := names[0].(string); ok {
			name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(first), "."))
		}
	}
	if raw, ok := reality["dest"].(string); ok {
		dest = strings.TrimSpace(raw)
	}
	return name, dest
}

// syncMirroredRealityInbounds applies an explicit SNI change to every other
// REALITY listener that mirrored the managed inbound's old server name and
// dest, so no rendered listener is left dialing the previous origin. A
// listener that did not mirror both fields is left exactly as written and is
// refused by the preflight if it cannot be proved against the new target.
func syncMirroredRealityInbounds(inbounds []any, oldName, oldDest, newName, newDest string) {
	if oldName == "" {
		return
	}
	for _, raw := range inbounds[1:] {
		inbound, _ := raw.(map[string]any)
		stream, _ := inbound["streamSettings"].(map[string]any)
		reality, _ := stream["realitySettings"].(map[string]any)
		name, dest := retainedRealityIdentity(reality)
		if reality == nil || !strings.EqualFold(strings.TrimSpace(fmt.Sprint(stream["security"])), "reality") {
			continue
		}
		if name != oldName || dest != oldDest {
			continue
		}
		reality["serverNames"] = []any{newName}
		reality["dest"] = newDest
	}
}
