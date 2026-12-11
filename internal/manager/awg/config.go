package awg

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/cps"
)

// AWGPeer represents a WireGuard peer entry in the server configuration.
//
//nolint:revive
type AWGPeer struct {
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key"`
	AllowedIPs   string `json:"allowed_ips"`
}

// AWGClientUserData represents metadata stored per client in clients.json / clientsTable.
//
//nolint:revive
type AWGClientUserData struct {
	ClientName             string       `json:"clientName"`
	CreationDate           string       `json:"creationDate,omitempty"`
	ClientPrivateKey       string       `json:"clientPrivateKey,omitempty"`
	ClientIP               string       `json:"clientIp,omitempty"`
	PSK                    string       `json:"psk,omitempty"`
	Enabled                bool         `json:"enabled"`
	AWGMimicry             string       `json:"awg_mimicry,omitempty"`
	LatestHandshake        string       `json:"latestHandshake,omitempty"`
	DataReceived           string       `json:"dataReceived,omitempty"`
	DataSent               string       `json:"dataSent,omitempty"`
	DataReceivedBytes      int64        `json:"dataReceivedBytes,omitempty"`
	DataSentBytes          int64        `json:"dataSentBytes,omitempty"`
	AllowedIPs             string       `json:"allowedIps,omitempty"`
	ExternalClient         bool         `json:"externalClient,omitempty"`
	TrialProfile           string       `json:"trial_profile,omitempty"`
	TrialFor               string       `json:"trial_for,omitempty"`
	TrialUserID            *string      `json:"trial_user_id,omitempty"`
	MainClientID           *string      `json:"main_client_id,omitempty"`
	TrialCreatedAt         string       `json:"trial_created_at,omitempty"`
	ExpiresAt              string       `json:"expires_at,omitempty"`
	RotatedAt              string       `json:"rotated_at,omitempty"`
	I1                     string       `json:"i1,omitempty"`
	I2                     string       `json:"i2,omitempty"`
	I3                     string       `json:"i3,omitempty"`
	I4                     string       `json:"i4,omitempty"`
	I5                     string       `json:"i5,omitempty"`
	RekeyAfterTime         *TimingRange `json:"rekey_after_time,omitempty"`
	RekeyTimeout           *TimingRange `json:"rekey_timeout,omitempty"`
	RejectAfterTime        *TimingRange `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       *TimingRange `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   *TimingRange `json:"max_handshake_attempts,omitempty"`
	PersistentKeepalive    *TimingRange `json:"persistent_keepalive,omitempty"`
	ContentPaddingAddition *string      `json:"content_padding_addition,omitempty"`
}

// AWGClient represents a client entry in the clients table.
//
//nolint:revive
type AWGClient struct {
	ClientID string            `json:"clientId"`
	UserData AWGClientUserData `json:"userData"`
}

// RenderServerConfig builds the WireGuard / AmneziaWG server configuration text.
// NOTE: I1-I5 parameters are CLIENT-only and are strictly excluded from the server configuration.
func RenderServerConfig(serverPrivKey string, subnetIP, subnetCIDR string, port string, mtu string, params *AWGParams, peers []AWGPeer) string {
	if mtu == "" {
		mtu = "1280"
	}
	if params == nil {
		params = &AWGParams{}
	}

	lines := []string{
		"[Interface]",
		fmt.Sprintf("PrivateKey = %s", serverPrivKey),
		fmt.Sprintf("Address = %s/%s", subnetIP, subnetCIDR),
		fmt.Sprintf("MTU = %s", mtu),
		fmt.Sprintf("ListenPort = %s", port),
		"Table = off",
	}

	mapping := []struct {
		val string
		key string
	}{
		{params.JunkPacketCount, "Jc"},
		{params.JunkPacketMinSize, "Jmin"},
		{params.JunkPacketMaxSize, "Jmax"},
		{params.InitPacketJunkSize, "S1"},
		{params.ResponsePacketJunkSize, "S2"},
		{params.CookieReplyPacketJunkSize, "S3"},
		{params.TransportPacketJunkSize, "S4"},
		{params.InitPacketMagicHeader, "H1"},
		{params.ResponsePacketMagicHeader, "H2"},
		{params.UnderloadPacketMagicHeader, "H3"},
		{params.TransportPacketMagicHeader, "H4"},
	}

	for _, item := range mapping {
		if item.val != "" {
			lines = append(lines, fmt.Sprintf("%s = %s", item.key, item.val))
		}
	}

	// AmneziaWG 3.x fields: superset of 2.0 — emitted only when set so that
	// 2.0-only backends keep rendering byte-identical configs.
	if params.HeaderProtectionKey != "" {
		lines = append(lines, fmt.Sprintf("HeaderProtectionKey = %s", params.HeaderProtectionKey))
	}
	if params.RandomTrailers != "" {
		lines = append(lines, fmt.Sprintf("RandomTrailers = %s", params.RandomTrailers))
	}
	if params.DisableCookies != "" {
		lines = append(lines, fmt.Sprintf("DisableCookies = %s", params.DisableCookies))
	}

	for _, peer := range peers {
		lines = append(lines, "", "[Peer]", fmt.Sprintf("PublicKey = %s", peer.PublicKey))
		if peer.PresharedKey != "" {
			lines = append(lines, fmt.Sprintf("PresharedKey = %s", peer.PresharedKey))
		}
		lines = append(lines, fmt.Sprintf("AllowedIPs = %s", peer.AllowedIPs))
	}

	return strings.Join(lines, "\n") + "\n"
}

// RenderClientConfig builds the WireGuard / AmneziaWG client configuration file text.
func RenderClientConfig(clientPrivKey string, clientIP string, serverPubKey string, psk string, endpoint string, dns1, dns2 string, mtu string, params *AWGParams, ud *AWGClientUserData) string {
	if serverPubKey == "" {
		log.Printf("WARNING: RenderClientConfig called with empty serverPubKey")
	}
	if mtu == "" {
		mtu = "1280"
	}
	if dns1 == "" {
		dns1 = "94.140.14.14"
	}
	if dns2 == "" {
		dns2 = "94.140.15.15"
	}
	if params == nil {
		params = &AWGParams{}
	}

	// A single resolver renders as one DNS entry. The policy resolver is
	// pushed as one address while policy routing is active, and duplicate
	// entries would only add noise. Distinct resolvers keep their order.
	dnsServers := dns1
	if dns2 != dns1 {
		dnsServers = dns1 + ", " + dns2
	}

	lines := []string{
		"[Interface]",
		fmt.Sprintf("Address = %s/32", clientIP),
		fmt.Sprintf("DNS = %s", dnsServers),
		fmt.Sprintf("PrivateKey = %s", clientPrivKey),
		fmt.Sprintf("MTU = %s", mtu),
	}

	mapping := []struct {
		val string
		key string
	}{
		{params.JunkPacketCount, "Jc"},
		{params.JunkPacketMinSize, "Jmin"},
		{params.JunkPacketMaxSize, "Jmax"},
		{params.InitPacketJunkSize, "S1"},
		{params.ResponsePacketJunkSize, "S2"},
		{params.CookieReplyPacketJunkSize, "S3"},
		{params.TransportPacketJunkSize, "S4"},
		{params.InitPacketMagicHeader, "H1"},
		{params.ResponsePacketMagicHeader, "H2"},
		{params.UnderloadPacketMagicHeader, "H3"},
		{params.TransportPacketMagicHeader, "H4"},
		{params.I1, "I1"},
		{params.I2, "I2"},
		{params.I3, "I3"},
		{params.I4, "I4"},
		{params.I5, "I5"},
	}

	for _, item := range mapping {
		if item.val != "" {
			lines = append(lines, fmt.Sprintf("%s = %s", item.key, item.val))
		}
	}

	if params.HeaderProtectionKey != "" {
		lines = append(lines, fmt.Sprintf("HeaderProtectionKey = %s", params.HeaderProtectionKey))
	}
	if params.RandomTrailers != "" {
		lines = append(lines, fmt.Sprintf("RandomTrailers = %s", params.RandomTrailers))
	}
	if params.DisableCookies != "" {
		lines = append(lines, fmt.Sprintf("DisableCookies = %s", params.DisableCookies))
	}

	if ud != nil {
		if ud.RekeyAfterTime != nil {
			lines = append(lines, fmt.Sprintf("RekeyAfterTime = %s", ud.RekeyAfterTime.String()))
		}
		if ud.RekeyTimeout != nil {
			lines = append(lines, fmt.Sprintf("RekeyTimeout = %s", ud.RekeyTimeout.String()))
		}
		if ud.RejectAfterTime != nil {
			lines = append(lines, fmt.Sprintf("RejectAfterTime = %s", ud.RejectAfterTime.String()))
		}
		if ud.KeepaliveTimeout != nil {
			lines = append(lines, fmt.Sprintf("KeepaliveTimeout = %s", ud.KeepaliveTimeout.String()))
		}
		if ud.MaxHandshakeAttempts != nil {
			lines = append(lines, fmt.Sprintf("MaxHandshakeAttempts = %s", ud.MaxHandshakeAttempts.String()))
		}
		if ud.ContentPaddingAddition != nil {
			lines = append(lines, fmt.Sprintf("ContentPaddingAddition = %s", *ud.ContentPaddingAddition))
		}
	}

	lines = append(lines,
		"",
		"[Peer]",
		fmt.Sprintf("PublicKey = %s", serverPubKey),
	)
	if psk != "" {
		lines = append(lines, fmt.Sprintf("PresharedKey = %s", psk))
	}
	lines = append(lines,
		"AllowedIPs = 0.0.0.0/0, ::/0",
		fmt.Sprintf("Endpoint = %s", endpoint),
	)
	if ud != nil && ud.PersistentKeepalive != nil {
		lines = append(lines, fmt.Sprintf("PersistentKeepalive = %s", ud.PersistentKeepalive.String()))
	} else {
		lines = append(lines, "PersistentKeepalive = 25")
	}

	return strings.Join(lines, "\n") + "\n"
}

// ParseCPSBlob parses AWG binary tag string format '<b 0xHEX>' or '<r N><b 0xHEX>' into raw bytes.
func ParseCPSBlob(tagStr string) ([]byte, error) {
	return cps.ParseCPSBlob(tagStr)
}

// ParseServerConfig extracts parameters and peers from a server WireGuard config file.

// stripComment removes an inline # or ; comment from a WireGuard/AmneziaWG
// config value. Cryptographic keys are base64 and never contain these markers.
func stripComment(val string) string {
	if i := strings.IndexAny(val, "#;"); i >= 0 {
		return strings.TrimSpace(val[:i])
	}
	return val
}

// configComment returns the line with the pinned parser's comment removed:
// everything from the first '#'. The pinned Linux parser strips '#' only (';'
// is not a comment character there), so a semicolon stays part of the line.
func configComment(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		return line[:i]
	}
	return line
}

// configLineIdentity returns a configuration line in exactly the form the
// pinned parser compares and stores it: its '#' comment removed and every
// whitespace character dropped. This one normalisation is the identity rule for
// sections and for peer public keys, so a key that the pinned command accepts
// with padding inside it is the same peer everywhere in this package.
func configLineIdentity(line string) string {
	line = configComment(line)
	var b strings.Builder
	b.Grow(len(line))
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ', '	', '\r', '\n', '\v', '\f':
		default:
			b.WriteByte(line[i])
		}
	}
	return b.String()
}

// sectionName returns the section a line starts under the pinned parser's
// identity: comment removed, all whitespace dropped, then an exact
// case-insensitive match against "[interface]" or "[peer]". bracketed reports
// that the line begins a section-like construct; a bracketed line that is
// neither header is rejected by the pinned parser, so callers must refuse it
// instead of guessing where a section began or ended.
func sectionName(line string) (name string, bracketed, ok bool) {
	id := configLineIdentity(line)
	if !strings.HasPrefix(id, "[") {
		return "", false, false
	}
	switch strings.ToLower(id) {
	case "[interface]":
		return "interface", true, true
	case "[peer]":
		return "peer", true, true
	}
	return "", true, false
}

// isSection reports whether the line is the header of the named section under
// the same identity rule every section consumer uses.
func isSection(line, name string) bool {
	got, _, ok := sectionName(line)
	return ok && got == name
}

// directiveValue returns the effective value of a "Key = Value" line when the
// line names key (case-insensitively), with any inline comment removed. It is
// the single identity rule for a directive line, so presence, insertion and
// removal of a peer cannot disagree about which directive they are looking at.
func directiveValue(line, key string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return "", false
	}
	name, value, ok := strings.Cut(trimmed, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(name), key) {
		return "", false
	}
	value = stripComment(strings.TrimSpace(value))
	if value == "" {
		return "", false
	}
	return value, true
}

// peerKeyFromLine returns the value of a PublicKey assignment exactly as the
// pinned parser reads it: comment removed, whitespace dropped, name matched
// case-insensitively. Peer identity is resolved through this one rule.
func peerKeyFromLine(line string) (string, bool) {
	id := configLineIdentity(line)
	const prefix = "PublicKey="
	if len(id) < len(prefix) || !strings.EqualFold(id[:len(prefix)], prefix) {
		return "", false
	}
	return id[len(prefix):], true
}

func ParseServerConfig(configText string) (map[string]string, []AWGPeer, error) {
	params := make(map[string]string)
	var peers []AWGPeer

	paramMap := map[string]string{
		"listenport":            "port",
		"mtu":                   "mtu",
		"table":                 "table",
		"jc":                    "junk_packet_count",
		"jmin":                  "junk_packet_min_size",
		"jmax":                  "junk_packet_max_size",
		"s1":                    "init_packet_junk_size",
		"s2":                    "response_packet_junk_size",
		"s3":                    "cookie_reply_packet_junk_size",
		"s4":                    "transport_packet_junk_size",
		"h1":                    "init_packet_magic_header",
		"h2":                    "response_packet_magic_header",
		"h3":                    "underload_packet_magic_header",
		"h4":                    "transport_packet_magic_header",
		"headerprotectionkey":   "header_protection_key",
		"header_protection_key": "header_protection_key",
		"randomtrailers":        "random_trailers",
		"random_trailers":       "random_trailers",
		"disablecookies":        "disable_cookies",
		"disable_cookies":       "disable_cookies",
	}

	var currentPeer *AWGPeer
	inInterface := false

	lines := strings.Split(configText, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") || trimmed == "" {
			continue
		}

		if isSection(trimmed, "interface") {
			if currentPeer != nil {
				peers = append(peers, *currentPeer)
				currentPeer = nil
			}
			inInterface = true
			continue
		}

		if isSection(trimmed, "peer") {
			if currentPeer != nil {
				peers = append(peers, *currentPeer)
			}
			currentPeer = &AWGPeer{}
			inInterface = false
			continue
		}

		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := stripComment(strings.TrimSpace(parts[1]))

		if inInterface {
			if mappedKey, ok := paramMap[strings.ToLower(key)]; ok {
				params[mappedKey] = val
			} else {
				params[key] = val
			}
		} else if currentPeer != nil {
			// Peer identity follows the pinned parser's rule (last
			// PublicKey assignment, comment and whitespace removed), so the
			// parser and every peer mutation report the same key.
			if publicKey, isKey := peerKeyFromLine(line); isKey {
				if publicKey != "" {
					currentPeer.PublicKey = publicKey
				}
				continue
			}
			switch strings.ToLower(key) {
			case "presharedkey":
				currentPeer.PresharedKey = val
			case "allowedips":
				currentPeer.AllowedIPs = val
			}
		}
	}

	if currentPeer != nil {
		peers = append(peers, *currentPeer)
	}

	return params, peers, nil
}

// GetUsedIPsFromConfig extracts assigned IPv4 addresses from the server configuration.
func GetUsedIPsFromConfig(configText string) []string {
	var ips []string
	ipRegex := regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)`)

	lines := strings.Split(configText, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "AllowedIPs") || strings.HasPrefix(trimmed, "Address") {
			if match := ipRegex.FindString(trimmed); match != "" {
				ips = append(ips, match)
			}
		}
	}
	return ips
}

// GetNextIP calculates the next sequential available IP in the subnet.
func GetNextIP(usedIPs []string, subnetAddr string, subnetCIDR int, gatewayIP string) (string, error) {
	cidrStr := fmt.Sprintf("%s/%d", subnetAddr, subnetCIDR)
	ip, ipNet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return "", fmt.Errorf("invalid subnet CIDR %s: %w", cidrStr, err)
	}

	usedSet := make(map[string]bool)
	for _, u := range usedIPs {
		usedSet[u] = true
	}
	if gatewayIP != "" {
		usedSet[gatewayIP] = true
	}

	// Calculate start and end IP within subnet
	current := make(net.IP, len(ip.To4()))
	copy(current, ip.To4())

	incIP := func(cur net.IP) {
		for j := len(cur) - 1; j >= 0; j-- {
			cur[j]++
			if cur[j] > 0 {
				break
			}
		}
	}

	// Skip network IP (e.g. .0)
	incIP(current)

	for ipNet.Contains(current) {
		// Check broadcast address
		isBroadcast := true
		for j := 0; j < len(current); j++ {
			if current[j] != (ipNet.IP[j] | ^ipNet.Mask[j]) {
				isBroadcast = false
				break
			}
		}
		if isBroadcast {
			break
		}

		ipStr := current.String()
		if !usedSet[ipStr] {
			return ipStr, nil
		}

		incIP(current)
	}

	return "", fmt.Errorf("subnet %s is exhausted; no more IPs available", cidrStr)
}

// ParseClientsTable parses JSON text into a list of AWGClient entries.
func ParseClientsTable(jsonData string) ([]AWGClient, error) {
	if strings.TrimSpace(jsonData) == "" {
		return []AWGClient{}, nil
	}

	var clients []AWGClient
	if err := json.Unmarshal([]byte(jsonData), &clients); err == nil {
		return clients, nil
	}

	// Fallback: try parsing legacy map[string]info format
	var legacyMap map[string]map[string]any
	if err := json.Unmarshal([]byte(jsonData), &legacyMap); err == nil {
		for clientID, info := range legacyMap {
			name := "Unknown"
			if n, ok := info["clientName"].(string); ok {
				name = n
			}
			clients = append(clients, AWGClient{
				ClientID: clientID,
				UserData: AWGClientUserData{
					ClientName: name,
					Enabled:    true,
				},
			})
		}
		return clients, nil
	}

	return nil, errors.New("failed to parse clients table JSON")
}

// SerializeClientsTable encodes clients table entries into formatted JSON.
func SerializeClientsTable(clients []AWGClient) (string, error) {
	b, err := json.MarshalIndent(clients, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to serialize clients table: %w", err)
	}
	return string(b), nil
}

// EnsureInterfaceTableOff verifies that the [Interface] section of a server WireGuard
// or AmneziaWG configuration contains 'Table = off'. If 'Table' is missing, it is injected
// into [Interface] (immediately after ListenPort, or after the last directive in [Interface]).
// If a non-'off' Table directive is present, it is replaced with 'Table = off'.
// Non-interface sections, existing peers, comments, and line ending styles are preserved.
func EnsureInterfaceTableOff(confText string) string {
	trimmedConf := strings.TrimSpace(confText)
	if trimmedConf == "" {
		return confText
	}

	hasCRLF := strings.Contains(confText, "\r\n")
	normalized := confText
	if hasCRLF {
		normalized = strings.ReplaceAll(confText, "\r\n", "\n")
	}

	lines := strings.Split(normalized, "\n")
	interfaceIdx := -1
	tableLineIdx := -1
	tableIsOff := false
	listenPortIdx := -1
	lastDirectiveIdx := -1

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if strings.EqualFold(trimmed, "[Interface]") {
			interfaceIdx = i
			// Continue scanning inside [Interface]
			for j := i + 1; j < len(lines); j++ {
				jTrimmed := strings.TrimSpace(lines[j])
				if strings.HasPrefix(jTrimmed, "[") {
					break
				}
				if jTrimmed == "" || strings.HasPrefix(jTrimmed, "#") || strings.HasPrefix(jTrimmed, ";") {
					continue
				}
				lastDirectiveIdx = j
				parts := strings.SplitN(jTrimmed, "=", 2)
				if len(parts) == 2 {
					key := strings.TrimSpace(parts[0])
					val := stripComment(strings.TrimSpace(parts[1]))
					if strings.EqualFold(key, "table") {
						tableLineIdx = j
						if strings.EqualFold(val, "off") {
							tableIsOff = true
						}
					}
					if strings.EqualFold(key, "listenport") {
						listenPortIdx = j
					}
				}
			}
			break
		}
	}

	if interfaceIdx == -1 {
		return confText
	}

	if tableLineIdx >= 0 {
		if tableIsOff {
			return confText
		}
		// Replace non-off Table directive with Table = off
		lines[tableLineIdx] = "Table = off"
		res := strings.Join(lines, "\n")
		if hasCRLF {
			res = strings.ReplaceAll(res, "\n", "\r\n")
		}
		return res
	}

	// Table directive is missing in [Interface]. Inject Table = off.
	insertAt := interfaceIdx + 1
	if listenPortIdx >= 0 {
		insertAt = listenPortIdx + 1
	} else if lastDirectiveIdx >= 0 {
		insertAt = lastDirectiveIdx + 1
	}

	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[:insertAt]...)
	out = append(out, "Table = off")
	out = append(out, lines[insertAt:]...)

	res := strings.Join(out, "\n")
	if hasCRLF {
		res = strings.ReplaceAll(res, "\n", "\r\n")
	}
	return res
}
