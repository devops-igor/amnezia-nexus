package health

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/cps"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ProbeAWGEndpoint performs a pure-Go UDP Noise IK handshake probe and measures RTT latency.
func ProbeAWGEndpoint(ctx context.Context, endpoint string, serverPubKey string, clientPrivKey string, psk string, hpKey string, h1, h2 uint32, s1, s2 int, timeout time.Duration) (time.Duration, error) {
	return ProbeAWGEndpointRange(ctx, endpoint, serverPubKey, clientPrivKey, psk, hpKey, h1, h2, s1, s2, timeout)
}

// ProbeAWGEndpointRange performs a pure-Go UDP Noise IK handshake probe with HeaderRange or uint32 headers and measures RTT latency.
func ProbeAWGEndpointRange(ctx context.Context, endpoint string, serverPubKey string, clientPrivKey string, psk string, hpKey string, h1, h2 any, s1, s2 int, timeout time.Duration) (time.Duration, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	serverPubBytes, err := DecodeKey(serverPubKey)
	if err != nil {
		return 0, fmt.Errorf("invalid server public key: %w", err)
	}

	var clientPrivBytes []byte
	if clientPrivKey != "" {
		clientPrivBytes, err = DecodeKey(clientPrivKey)
		if err != nil {
			return 0, fmt.Errorf("invalid client private key: %w", err)
		}
	}

	var pskBytes []byte
	if psk != "" {
		pskBytes, err = DecodeKey(psk)
		if err != nil {
			return 0, fmt.Errorf("invalid preshared key: %w", err)
		}
	}

	var hpKeyBytes []byte
	if hpKey != "" {
		hpKeyBytes, err = DecodeKey(hpKey)
		if err != nil {
			return 0, fmt.Errorf("invalid header protection key: %w", err)
		}
	}

	var initPacket []byte
	var state *NoiseClientState
	if hpKeyBytes != nil {
		initPacket, state, err = BuildAWGInitiationPacketObfuscated(serverPubBytes, clientPrivBytes, pskBytes, hpKeyBytes, h1, s1)
	} else {
		initPacket, state, err = BuildAWGInitiationPacket(serverPubBytes, clientPrivBytes, pskBytes, h1, s1)
	}
	if err != nil {
		return 0, fmt.Errorf("failed to build initiation packet: %w", err)
	}

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", endpoint)
	if err != nil {
		return 0, fmt.Errorf("failed to dial UDP endpoint %s: %w", endpoint, err)
	}
	defer func() {
		_ = conn.Close()
	}()

	tStart := time.Now()
	if err := conn.SetDeadline(tStart.Add(timeout)); err != nil {
		return 0, err
	}

	if _, err := conn.Write(initPacket); err != nil {
		return 0, fmt.Errorf("failed to send handshake initiation: %w", err)
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, fmt.Errorf("failed to receive handshake response: %w", err)
	}

	rtt := time.Since(tStart)
	if hpKeyBytes != nil {
		if !VerifyAWGResponsePacketObfuscated(buf[:n], state, hpKeyBytes, h2, s2) {
			return 0, errors.New("handshake response verification failed")
		}
	} else if !VerifyAWGResponsePacket(buf[:n], state, h2, s2) {
		return 0, errors.New("handshake response verification failed")
	}

	return rtt, nil
}

// extractHeaderProtectionKey extracts the base64 header protection key from an
// awgParams object (map[string]any or map[string]string). Returns "" when absent.
func extractHeaderProtectionKey(awgParams any) string {
	v, _ := getMapParamValue(awgParams, AWGParameterKeys(AWGParamHeaderProtectionKey)...)
	return v
}

// DefaultMimicryProfile defines the default mimicry profile used for reachability and health probes.
const DefaultMimicryProfile = "sip"

// ExtractHeaderProtectionKey is the exported form of extractHeaderProtectionKey,
// used by callers that resolve probe parameters from backend server configs.
func ExtractHeaderProtectionKey(awgParams any) string {
	return extractHeaderProtectionKey(awgParams)
}

// ExtractPreambles extracts CPS mimicry and junk preambles for a probe.
// If mimicryProfile is non-empty, it generates preambles for that profile.
// Otherwise, it parses stored i1-i5 parameters from awgParams.
func ExtractPreambles(ctx context.Context, mimicryProfile string, awgParams map[string]any) [][]byte {
	return extractPreambles(ctx, mimicryProfile, awgParams)
}

func extractPreambles(ctx context.Context, mimicryProfile string, awgParams map[string]any) [][]byte {
	var preambles [][]byte
	if mimicryProfile != "" {
		packets, err := cps.GenerateMimicryPackets(ctx, mimicryProfile, "", nil)
		if err == nil {
			for _, k := range []string{"i1", "i2", "i3", "i4", "i5"} {
				if blobStr, ok := packets[k]; ok && blobStr != "" {
					if raw, err := cps.ParseCPSBlob(blobStr); err == nil && len(raw) > 0 {
						preambles = append(preambles, raw)
					}
				}
			}
		}
	} else if awgParams != nil {
		for _, k := range []string{"i1", "i2", "i3", "i4", "i5"} {
			if v, ok := awgParams[k]; ok {
				if strVal, isStr := v.(string); isStr && strVal != "" {
					if raw, err := cps.ParseCPSBlob(strVal); err == nil && len(raw) > 0 {
						preambles = append(preambles, raw)
					}
				}
			}
		}
	}
	preambles = append(preambles, extractJunkPreambles(awgParams)...)
	return preambles
}

func extractJunkPreambles(awgParams map[string]any) [][]byte {
	if awgParams == nil {
		return nil
	}
	jcVal, ok := awgParams["junk_packet_count"]
	if !ok {
		return nil
	}
	jc, _ := strconv.Atoi(fmt.Sprint(jcVal))
	jmin, _ := strconv.Atoi(fmt.Sprint(awgParams["junk_packet_min_size"]))
	jmax, _ := strconv.Atoi(fmt.Sprint(awgParams["junk_packet_max_size"]))
	if jmin <= 0 {
		jmin = 10
	}
	if jmax < jmin {
		jmax = jmin + 20
	}
	var preambles [][]byte
	for i := 0; i < jc; i++ {
		diff := jmax - jmin + 1
		pLenBig, _ := rand.Int(rand.Reader, big.NewInt(int64(diff)))
		pLen := jmin + int(pLenBig.Int64())
		pData := make([]byte, pLen)
		_, _ = rand.Read(pData)
		preambles = append(preambles, pData)
	}
	return preambles
}

// getMapParamValue resolves one parameter from the keys its readers accept,
// preferring the earlier spelling in keys when the record carries more than one.
// A stored key matches when it normalizes to the same form as an accepted
// spelling, so case and separators never decide whether a record's parameter is
// read: the parameter table in params.go is what decides.
func getMapParamValue(awgParams any, keys ...string) (string, bool) {
	rank := make(map[string]int, len(keys))
	for i, k := range keys {
		if _, seen := rank[NormalizeAWGParameterKey(k)]; !seen {
			rank[NormalizeAWGParameterKey(k)] = i
		}
	}
	best, bestRank := "", len(keys)
	for key, value := range awgParameterValues(awgParams) {
		if r, accepts := rank[NormalizeAWGParameterKey(key)]; accepts && r < bestRank {
			best, bestRank = value, r
		}
	}
	return best, bestRank < len(keys)
}

// awgParameterValues returns the parameters a stored record carries, with the
// empty and nil values a reader must not select already dropped. Both supported
// representations answer the same map, so a reader resolves a parameter the same
// way whichever one it was handed.
func awgParameterValues(awgParams any) map[string]string {
	switch m := awgParams.(type) {
	case map[string]any:
		values := make(map[string]string, len(m))
		for key, raw := range m {
			if raw == nil {
				continue
			}
			if value := fmt.Sprint(raw); value != "" {
				values[key] = value
			}
		}
		return values
	case map[string]string:
		values := make(map[string]string, len(m))
		for key, value := range m {
			if value != "" {
				values[key] = value
			}
		}
		return values
	}
	return nil
}

// ExtractAWGExplicitParams extracts H1, H2, S1, S2 from an awgParams object (map[string]any or map[string]string).
// It returns found=true ONLY if at least one explicit header limit or junk parameter key is present and parsed.
func ExtractAWGExplicitParams(awgParams any) (h1, h2 uint32, s1, s2 int, found bool) {
	rangeH1, rangeH2, s1, s2, found := awgExplicitHeaderValues(awgParams)
	return rangeH1.Lo, rangeH2.Lo, s1, s2, found
}

// ExtractAWGExplicitRanges extracts H1, H2 as HeaderRange, and S1, S2 from an awgParams object (map[string]any or map[string]string).
func ExtractAWGExplicitRanges(awgParams any) (h1, h2 models.HeaderRange, s1, s2 int, found bool) {
	return awgExplicitHeaderValues(awgParams)
}

// awgExplicitHeaderValues resolves the header and junk parameters a stored
// record states explicitly. Both exported forms of this read derive from it, so
// the shorter uint32 form and the range form cannot disagree about a record.
func awgExplicitHeaderValues(awgParams any) (h1, h2 models.HeaderRange, s1, s2 int, found bool) {
	s1, s2 = -1, -1
	if awgParams == nil {
		return h1, h2, s1, s2, false
	}
	h1, foundH1 := awgExplicitHeaderRange(awgParams, AWGParamInitMagicHeader)
	h2, foundH2 := awgExplicitHeaderRange(awgParams, AWGParamResponseMagicHeader)
	var foundS1, foundS2 bool
	if s1, foundS1 = awgExplicitJunkSize(awgParams, AWGParamInitPacketJunkSize); !foundS1 {
		s1 = -1
	}
	if s2, foundS2 = awgExplicitJunkSize(awgParams, AWGParamResponsePacketJunkSize); !foundS2 {
		s2 = -1
	}
	if foundH1 || foundH2 || foundS1 || foundS2 {
		return h1, h2, s1, s2, true
	}
	// Another explicit obfuscation parameter proves an explicit configuration
	// just as H1/H2/S1/S2 do. The set is named by parameter and resolved through
	// the shared table, so every spelling a reader accepts counts here too.
	return h1, h2, s1, s2, anyAWGParameterPresent(awgParams, awgExplicitObfuscationParameters)
}

// awgExplicitHeaderRange reads one magic-header parameter as the range it
// states. An unreadable or degenerate value is not a stated header.
func awgExplicitHeaderRange(awgParams any, canonical string) (models.HeaderRange, bool) {
	raw, ok := getMapParamValue(awgParams, AWGParameterKeys(canonical)...)
	if !ok {
		return models.HeaderRange{}, false
	}
	header, err := models.ParseHeaderRange(raw)
	if err != nil || header.IsZero() {
		return models.HeaderRange{}, false
	}
	return header, true
}

// awgExplicitJunkSize reads one junk-size parameter. A negative or unreadable
// value is not a stated size.
func awgExplicitJunkSize(awgParams any, canonical string) (int, bool) {
	raw, ok := getMapParamValue(awgParams, AWGParameterKeys(canonical)...)
	if !ok {
		return 0, false
	}
	size, err := strconv.Atoi(raw)
	if err != nil || size < 0 {
		return 0, false
	}
	return size, true
}

// ExtractAWGHeaderRanges extracts H1, H2 as HeaderRange, and S1, S2 from an awgParams object.
func ExtractAWGHeaderRanges(awgParams any, defaultH1, defaultH2 any, defaultS1, defaultS2 int) (h1, h2 models.HeaderRange, s1, s2 int) {
	expH1, expH2, expS1, expS2, found := ExtractAWGExplicitRanges(awgParams)
	d1, _ := models.ParseHeaderRange(defaultH1)
	d2, _ := models.ParseHeaderRange(defaultH2)
	if !found {
		if d1.IsZero() {
			return models.HeaderRange{}, models.HeaderRange{}, -1, -1
		}
		return d1, d2, defaultS1, defaultS2
	}

	h1 = expH1
	h2 = expH2
	s1 = expS1
	s2 = expS2

	if h1.IsZero() {
		if !d1.IsZero() {
			h1 = d1
		} else {
			h1 = models.DegenerateHeaderRange(DefaultH1)
		}
	}
	if h2.IsZero() {
		if !d2.IsZero() {
			h2 = d2
		} else {
			h2 = models.DegenerateHeaderRange(DefaultH2)
		}
	}
	if s1 < 0 {
		if defaultS1 >= 0 {
			s1 = defaultS1
		} else {
			s1 = DefaultS1
		}
	}
	if s2 < 0 {
		if defaultS2 >= 0 {
			s2 = defaultS2
		} else {
			s2 = DefaultS2
		}
	}
	return h1, h2, s1, s2
}

// ExtractAWGHeaderLimits extracts H1, H2, S1, S2 from an awgParams object (map[string]any or map[string]string),
// falling back to the supplied default values if not found or zero.
// If defaultH1 == 0 and no explicit AWG parameter keys are present in awgParams,
// it preserves zero/negative values rather than substituting legacy defaults.
func ExtractAWGHeaderLimits(awgParams any, defaultH1, defaultH2 uint32, defaultS1, defaultS2 int) (h1, h2 uint32, s1, s2 int) {
	expH1, expH2, expS1, expS2, found := ExtractAWGExplicitParams(awgParams)
	if !found {
		if defaultH1 == 0 {
			return 0, 0, -1, -1
		}
		return defaultH1, defaultH2, defaultS1, defaultS2
	}

	h1 = expH1
	h2 = expH2
	s1 = expS1
	s2 = expS2

	if h1 == 0 {
		if defaultH1 > 0 {
			h1 = defaultH1
		} else {
			h1 = DefaultH1
		}
	}
	if h2 == 0 {
		if defaultH2 > 0 {
			h2 = defaultH2
		} else {
			h2 = DefaultH2
		}
	}
	if s1 < 0 {
		if defaultS1 >= 0 {
			s1 = defaultS1
		} else {
			s1 = DefaultS1
		}
	}
	if s2 < 0 {
		if defaultS2 >= 0 {
			s2 = defaultS2
		} else {
			s2 = DefaultS2
		}
	}
	return h1, h2, s1, s2
}

func extractAWGHeaderLimits(awgParams map[string]any) (h1, h2 models.HeaderRange, s1, s2 int) {
	return ExtractAWGHeaderRanges(awgParams, DefaultH1, DefaultH2, DefaultS1, DefaultS2)
}

// PerformAWGHandshake executes a complete AWG reachability probe including preambles and CPS blobs.
func PerformAWGHandshake(ctx context.Context, host string, port int, serverPubKey string, clientPrivKey string, psk string, hpKey string, awgParams map[string]any, mimicryProfile string, timeout time.Duration) (map[string]any, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	endpoint := net.JoinHostPort(strings.Trim(strings.TrimSpace(host), "[]"), strconv.Itoa(port))

	preambles := extractPreambles(ctx, mimicryProfile, awgParams)
	h1, h2, s1, s2 := extractAWGHeaderLimits(awgParams)

	// Dial socket
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", endpoint)
	if err != nil {
		return map[string]any{
			"reachable":          false,
			"latency_ms":         0,
			"protocol":           "awg",
			"handshake_complete": false,
			"profile":            mimicryProfile,
			"last_checked":       time.Now().UTC().Format(time.RFC3339),
			"error":              err.Error(),
		}, nil
	}
	defer func() {
		_ = conn.Close()
	}()

	tStart := time.Now()
	if err := conn.SetDeadline(tStart.Add(timeout)); err != nil {
		return nil, err
	}

	// Send preambles
	for _, p := range preambles {
		_, _ = conn.Write(p)
	}

	// Send Handshake
	serverPubBytes, err := DecodeKey(serverPubKey)
	if err != nil {
		return nil, err
	}
	var clientPrivBytes, pskBytes []byte
	if clientPrivKey != "" {
		clientPrivBytes, _ = DecodeKey(clientPrivKey)
	}
	if psk != "" {
		pskBytes, _ = DecodeKey(psk)
	}

	if hpKey == "" && awgParams != nil {
		hpKey = extractHeaderProtectionKey(awgParams)
	}
	var hpKeyBytes []byte
	if hpKey != "" {
		hpKeyBytes, err = DecodeKey(hpKey)
		if err != nil {
			return nil, fmt.Errorf("invalid header protection key: %w", err)
		}
	}

	var initPacket []byte
	var state *NoiseClientState
	if hpKeyBytes != nil {
		initPacket, state, err = BuildAWGInitiationPacketObfuscated(serverPubBytes, clientPrivBytes, pskBytes, hpKeyBytes, h1, s1)
	} else {
		initPacket, state, err = BuildAWGInitiationPacket(serverPubBytes, clientPrivBytes, pskBytes, h1, s1)
	}
	if err != nil {
		return nil, err
	}

	if _, err := conn.Write(initPacket); err != nil {
		return map[string]any{
			"reachable":          false,
			"latency_ms":         0,
			"protocol":           "awg",
			"handshake_complete": false,
			"profile":            mimicryProfile,
			"last_checked":       time.Now().UTC().Format(time.RFC3339),
			"error":              err.Error(),
		}, nil
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return map[string]any{
			"reachable":          false,
			"latency_ms":         0,
			"protocol":           "awg",
			"handshake_complete": false,
			"profile":            mimicryProfile,
			"last_checked":       time.Now().UTC().Format(time.RFC3339),
			"error":              "Handshake timeout (no response from server)",
		}, nil
	}

	rtt := time.Since(tStart)
	latencyMs := int(rtt.Milliseconds())
	if latencyMs <= 0 {
		latencyMs = 1
	}

	var verified bool
	if hpKeyBytes != nil {
		verified = VerifyAWGResponsePacketObfuscated(buf[:n], state, hpKeyBytes, h2, s2)
	} else {
		verified = VerifyAWGResponsePacket(buf[:n], state, h2, s2)
	}

	if !verified {
		return map[string]any{
			"reachable":          false,
			"latency_ms":         latencyMs,
			"protocol":           "awg",
			"handshake_complete": false,
			"profile":            mimicryProfile,
			"last_checked":       time.Now().UTC().Format(time.RFC3339),
			"error":              "Handshake response verification failed",
		}, nil
	}

	return map[string]any{
		"reachable":          true,
		"latency_ms":         latencyMs,
		"protocol":           "awg",
		"handshake_complete": true,
		"profile":            mimicryProfile,
		"last_checked":       time.Now().UTC().Format(time.RFC3339),
		"error":              "",
	}, nil
}

// RunAutoTrialProfiles tests reachability across all 4 AWG mimicry profiles.
func RunAutoTrialProfiles(ctx context.Context, host string, port int, serverPubKey string, clientPrivKey string, psk string, hpKey string, awgParams map[string]any, timeout time.Duration) (map[string]map[string]any, error) {
	profiles := []string{"tls", "quic", "dns", "sip"}
	results := make(map[string]map[string]any)

	for _, proto := range profiles {
		res, err := PerformAWGHandshake(ctx, host, port, serverPubKey, clientPrivKey, psk, hpKey, awgParams, proto, timeout)
		if err != nil {
			results[proto] = map[string]any{
				"reachable":          false,
				"latency_ms":         0,
				"protocol":           "awg",
				"handshake_complete": false,
				"profile":            proto,
				"last_checked":       time.Now().UTC().Format(time.RFC3339),
				"error":              err.Error(),
			}
		} else {
			results[proto] = res
		}
	}

	return results, nil
}
