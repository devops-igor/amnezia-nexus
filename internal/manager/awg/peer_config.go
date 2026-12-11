package awg

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

type wgShowPeerStat struct {
	LatestHandshake   string
	DataReceived      string
	DataSent          string
	DataReceivedBytes int64
	DataSentBytes     int64
	AllowedIPs        string
}

func parseWGShow(out string) map[string]wgShowPeerStat {
	stats := make(map[string]wgShowPeerStat)
	var currentPeer string
	var currentStat wgShowPeerStat

	lines := strings.Split(out, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "peer:") {
			if currentPeer != "" {
				stats[currentPeer] = currentStat
			}
			currentPeer = strings.TrimSpace(strings.TrimPrefix(trimmed, "peer:"))
			currentStat = wgShowPeerStat{}
		} else if currentPeer != "" && strings.Contains(trimmed, ":") {
			parts := strings.SplitN(trimmed, ":", 2)
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			switch k {
			case "latest handshake":
				currentStat.LatestHandshake = v
			case "transfer":
				tfParts := strings.Split(v, ",")
				if len(tfParts) == 2 {
					rx := strings.TrimSpace(strings.TrimSuffix(tfParts[0], "received"))
					tx := strings.TrimSpace(strings.TrimSuffix(tfParts[1], "sent"))
					currentStat.DataReceived = rx
					currentStat.DataSent = tx
					currentStat.DataReceivedBytes = parseSizeHuman(rx)
					currentStat.DataSentBytes = parseSizeHuman(tx)
				}
			case "allowed ips":
				currentStat.AllowedIPs = v
			}
		}
	}
	if currentPeer != "" {
		stats[currentPeer] = currentStat
	}
	return stats
}

func parseSizeHuman(s string) int64 {
	parts := strings.Fields(s)
	if len(parts) != 2 {
		return 0
	}
	val, err := strconv.ParseFloat(parts[0], 64)
	if err != nil {
		return 0
	}
	mult := int64(1)
	switch strings.ToLower(parts[1]) {
	case "kib", "kb":
		mult = 1024
	case "mib", "mb":
		mult = 1024 * 1024
	case "gib", "gb":
		mult = 1024 * 1024 * 1024
	case "tib", "tb":
		mult = 1024 * 1024 * 1024 * 1024
	}
	return int64(val * float64(mult))
}

// peerBlock is one [Peer] section of a configuration, located by
// scanPeerBlocks. start is the header's line index and end the exclusive index
// of the line that begins the next section.
type peerBlock struct {
	start  int
	end    int
	key    string
	hasKey bool
}

// scanPeerBlocks locates every [Peer] section under the pinned parser's section
// identity (see sectionName). A bracketed line that is neither a supported
// header is rejected by the pinned parser, so this scan refuses it with an
// error instead of guessing which block it terminates; callers report that
// error rather than acting on a configuration the tools would not apply.
func scanPeerBlocks(confText string) ([]peerBlock, error) {
	lines := strings.Split(confText, "\n")
	var blocks []peerBlock
	open := -1
	closeBlock := func(end int) {
		if open < 0 {
			return
		}
		key, ok := effectivePeerKey(lines[open+1 : end])
		blocks = append(blocks, peerBlock{start: open, end: end, key: key, hasKey: ok})
		open = -1
	}
	for i, line := range lines {
		name, bracketed, ok := sectionName(line)
		if bracketed && !ok {
			return nil, fmt.Errorf("refusing to interpret configuration section %q", strings.TrimSpace(line))
		}
		if !ok {
			continue
		}
		if open >= 0 {
			closeBlock(i)
		}
		if name == "peer" {
			open = i
		}
	}
	closeBlock(len(lines))
	return blocks, nil
}

// effectivePeerKey returns the public key the pinned parser assigns to a peer
// block: the LAST non-empty PublicKey= assignment in it, because each
// assignment overwrites the previous value. Both the comment and all whitespace
// are removed first, exactly as the command does, so a padded key is the same
// peer here as it is there. ok is false when the block makes no assignment.
func effectivePeerKey(lines []string) (string, bool) {
	var key string
	var found bool
	for _, line := range lines {
		value, isAssignment := peerKeyFromLine(line)
		if !isAssignment || value == "" {
			continue
		}
		key, found = value, true
	}
	return key, found
}

// managedPeerKeyError refuses a key that cannot be written into the
// configuration under the identity the pinned parser will read back. That
// parser drops '#' comments and every whitespace character from a directive, so
// such a key would be stored as a different peer than the client record names;
// an empty key identifies no peer at all.
func managedPeerKeyError(key string) error {
	if key == "" {
		return errors.New("peer public key is empty")
	}
	if configLineIdentity(key) != key {
		return fmt.Errorf("peer public key %q is not representable in the configuration grammar", key)
	}
	return nil
}

// upsertPeerInConfig replaces the [Peer] section whose effective PublicKey
// matches peerSection's effective PublicKey, or appends the section when no
// such peer exists. [Peer] blocks whose effective PublicKey is listed in
// removePubKeys are dropped (stale identity that was re-keyed under the same
// client name). Duplicate blocks for the same effective key are collapsed.
// Every other line, including unrelated peers and their comments, is preserved
// byte-for-byte.
func upsertPeerInConfig(confText, peerSection string, removePubKeys ...string) (string, error) {
	confText = EnsureInterfaceTableOff(confText)
	peerLines := strings.Split(strings.TrimSpace(peerSection), "\n")
	newPub, ok := effectivePeerKey(peerLines)
	if !ok {
		return "", errors.New("peer section is missing a PublicKey line")
	}
	if err := managedPeerKeyError(newPub); err != nil {
		return "", err
	}

	blocks, err := scanPeerBlocks(confText)
	if err != nil {
		return "", err
	}
	lines := strings.Split(confText, "\n")
	var out []string
	written := false
	prev := 0
	for _, block := range blocks {
		out = append(out, lines[prev:block.start]...)
		prev = block.end
		if !block.hasKey {
			return "", fmt.Errorf("configuration [Peer] section at line %d has no PublicKey", block.start+1)
		}
		stale := false
		for _, rk := range removePubKeys {
			if rk != "" && rk != newPub && rk == block.key {
				stale = true
				break
			}
		}
		switch {
		case stale, block.key == newPub:
			if !written {
				out = append(out, peerLines...)
				written = true
			}
			// Duplicate block for the same key: drop it.
		default:
			out = append(out, lines[block.start:block.end]...)
		}
	}
	out = append(out, lines[prev:]...)
	if !written {
		// Blank separator line before the appended peer, mirroring the
		// formatting awg-quick conf files get from the portal.
		for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			out = out[:len(out)-1]
		}
		if len(out) > 0 {
			out = append(out, "")
		}
		out = append(out, peerLines...)
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n", nil
}

// peerSectionPresent reports whether confText already declares a peer whose
// EFFECTIVE public key is pubKey — the key the pinned parser will use, not the
// first assignment that happens to appear. Peer identity is the public key, so
// presence is the entire "enabled" state: every other field of that block
// belongs to the peer as it stands, including fields this panel never renders.
func peerSectionPresent(confText, pubKey string) (bool, error) {
	if err := managedPeerKeyError(pubKey); err != nil {
		return false, err
	}
	blocks, err := scanPeerBlocks(confText)
	if err != nil {
		return false, err
	}
	for _, block := range blocks {
		if !block.hasKey {
			return false, fmt.Errorf("configuration [Peer] section at line %d has no PublicKey", block.start+1)
		}
		if block.key == pubKey {
			return true, nil
		}
	}
	return false, nil
}

// convergePeerState returns confText with the peer for pubKey present (enable)
// or absent (disable), and reports whether the bytes changed. The requested
// state is compared against the configuration itself instead of being assumed:
//
//   - enabling a peer that already owns a [Peer] block returns the input
//     untouched, so a repeated enable cannot append a duplicate section and the
//     peer-only fields of that block survive;
//   - disabling removes every [Peer] block for that public key through the
//     shared removal helper, and leaves the input untouched when the peer is
//     genuinely absent.
//
// Callers must skip the configuration write when changed is false, but they
// must still establish the running interface's membership before reporting
// success: see applyPeerState.
func convergePeerState(confText, pubKey, clientIP, psk string, enable bool) (newConfig string, changed bool, err error) {
	present, err := peerSectionPresent(confText, pubKey)
	if err != nil {
		return confText, false, err
	}
	if enable == present {
		return confText, false, nil
	}
	if enable {
		newConfig, err = upsertPeerInConfig(confText, peerSectionFor(false, pubKey, psk, clientIP, ""))
		if err != nil {
			return confText, false, err
		}
		return newConfig, newConfig != confText, nil
	}
	newConfig = removePeerFromConfig(confText, pubKey, clientIP)
	return newConfig, newConfig != confText, nil
}

// peerSectionFor renders the [Peer] section to append to the server config.
// Probe peers carry no PresharedKey line: the prober probes with psk="", so
// both sides must derive IKpsk2 keys with a zero PSK.
func peerSectionFor(isProbePeer bool, clientPubKey, psk, clientIP, allowedIPs string) string {
	if isProbePeer {
		if allowedIPs == "" {
			allowedIPs = clientIP + "/32"
		}
		return fmt.Sprintf("\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", clientPubKey, allowedIPs)
	}
	return fmt.Sprintf("\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n", clientPubKey, psk, clientIP)
}

// blockMatchesIP reports whether any AllowedIPs directive of the block names
// target. It is the legacy fallback used only when a public key is not supplied.
func blockMatchesIP(block []string, target net.IP) bool {
	for _, line := range block {
		rawIPs, ok := directiveValue(line, "AllowedIPs")
		if !ok {
			continue
		}
		for _, part := range strings.Split(rawIPs, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			parsedIP, _, err := net.ParseCIDR(part)
			if err != nil {
				parsedIP = net.ParseIP(part)
			}
			if parsedIP != nil && parsedIP.Equal(target) {
				return true
			}
		}
	}
	return false
}

// extractPeerSection returns the text of the [Peer] block whose effective public
// key is pubKey, or the legacy fallback block whose AllowedIPs names ip. It uses
// the same block and key identity as every other peer path.
func extractPeerSection(confText, pubKey, ip string) string {
	blocks, err := scanPeerBlocks(confText)
	if err != nil {
		return ""
	}
	var targetIP net.IP
	if ip != "" {
		targetIP = net.ParseIP(strings.TrimSpace(ip))
	}
	lines := strings.Split(confText, "\n")
	for _, block := range blocks {
		match := pubKey != "" && block.hasKey && block.key == pubKey
		if !match && targetIP != nil {
			match = blockMatchesIP(lines[block.start+1:block.end], targetIP)
		}
		if match {
			return strings.Join(lines[block.start:block.end], "\n")
		}
	}
	return ""
}

// removePeerFromConfig removes every [Peer] block whose effective public key is
// pubKey (or, when no key is supplied, whose AllowedIPs names ip). A genuinely
// absent peer leaves the input bytes untouched — including trailing blank lines
// — so a settled disable cannot turn into a formatting rewrite. Unrelated lines
// and peers are preserved byte-for-byte.
func removePeerFromConfig(confText, pubKey, ip string) string {
	blocks, err := scanPeerBlocks(confText)
	if err != nil {
		return confText
	}
	var targetIP net.IP
	if ip != "" {
		targetIP = net.ParseIP(strings.TrimSpace(ip))
	}
	lines := strings.Split(confText, "\n")
	var out []string
	prev := 0
	removed := false
	for _, block := range blocks {
		match := false
		if pubKey != "" {
			match = block.hasKey && block.key == pubKey
		} else if targetIP != nil {
			match = blockMatchesIP(lines[block.start+1:block.end], targetIP)
		}
		if !match {
			continue
		}
		out = append(out, lines[prev:block.start]...)
		prev = block.end
		removed = true
	}
	if !removed {
		return confText
	}
	out = append(out, lines[prev:]...)
	return EnsureInterfaceTableOff(strings.Join(out, "\n"))
}
