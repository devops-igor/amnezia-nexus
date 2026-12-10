package health

import "strings"

// AWGParameter names one AWG parameter the panel stores in a server's protocol
// metadata: the canonical spelling the panel writes, together with every other
// spelling a reader resolves that parameter from.
//
// This table is the single definition of which stored keys name which
// parameter. The probe extractors in this package resolve parameters through
// it, the device renderer and the metadata decoder take their accepted
// spellings from it, and the install reconciliation removes or replaces a
// parameter through it. A record can therefore not carry a spelling one reader
// resolves while the producer leaves it behind: writers and readers share one
// spelling set instead of each keeping a list that drifts from the other.
type AWGParameter struct {
	// Canonical is the spelling the panel writes and the spelling readers
	// prefer when more than one is present.
	Canonical string
	// Spellings are the other spellings a reader resolves this parameter
	// from: the abbreviations the saved configuration uses (S1, H2, Jc) and
	// the legacy alternatives stored records, backups and restored protocol
	// maps carry.
	Spellings []string
}

// AWG parameter canonical names. A caller that stores, renders, decodes or
// reconciles one of these parameters names it through these constants, so a
// spelling can only enter the system through AWGParameters below.
const (
	AWGParamPort                   = "port"
	AWGParamMTU                    = "mtu"
	AWGParamJunkPacketCount        = "junk_packet_count"
	AWGParamJunkPacketMinSize      = "junk_packet_min_size"
	AWGParamJunkPacketMaxSize      = "junk_packet_max_size"
	AWGParamInitPacketJunkSize     = "init_packet_junk_size"
	AWGParamResponsePacketJunkSize = "response_packet_junk_size"
	AWGParamCookieReplyJunkSize    = "cookie_reply_packet_junk_size"
	AWGParamTransportJunkSize      = "transport_packet_junk_size"
	AWGParamInitMagicHeader        = "init_packet_magic_header"
	AWGParamResponseMagicHeader    = "response_packet_magic_header"
	AWGParamUnderloadMagicHeader   = "underload_packet_magic_header"
	AWGParamTransportMagicHeader   = "transport_packet_magic_header"
	AWGParamHeaderProtectionKey    = "header_protection_key"
	AWGParamRandomTrailers         = "random_trailers"
	AWGParamDisableCookies         = "disable_cookies"
)

// awgParameters lists the parameters the saved server configuration proves.
// Client-only material (the i1-i5 blobs, content padding and the client
// addressing fields) is deliberately absent: no remote configuration carries
// it, so no writer may replace or remove it.
//
// The legacy spellings are the ones the panel's readers, backup redaction and
// restore actually accept: listenport is how the saved configuration and older
// records spell the listen port, hpkey and headerprotectionkey are the shipped
// header-protection aliases, underload_packet_junk_size is an s3 alias the
// device renderer reads, and cookie_reply_packet_magic_header is the h3 alias
// it reads for the same reason.
var awgParameters = []AWGParameter{
	{Canonical: AWGParamPort, Spellings: []string{"listenport"}},
	{Canonical: AWGParamMTU},
	{Canonical: AWGParamJunkPacketCount, Spellings: []string{"jc"}},
	{Canonical: AWGParamJunkPacketMinSize, Spellings: []string{"jmin"}},
	{Canonical: AWGParamJunkPacketMaxSize, Spellings: []string{"jmax"}},
	{Canonical: AWGParamInitPacketJunkSize, Spellings: []string{"s1"}},
	{Canonical: AWGParamResponsePacketJunkSize, Spellings: []string{"s2"}},
	{Canonical: AWGParamCookieReplyJunkSize, Spellings: []string{"underload_packet_junk_size", "s3"}},
	{Canonical: AWGParamTransportJunkSize, Spellings: []string{"s4"}},
	{Canonical: AWGParamInitMagicHeader, Spellings: []string{"h1"}},
	{Canonical: AWGParamResponseMagicHeader, Spellings: []string{"h2"}},
	{Canonical: AWGParamUnderloadMagicHeader, Spellings: []string{"cookie_reply_packet_magic_header", "h3"}},
	{Canonical: AWGParamTransportMagicHeader, Spellings: []string{"h4"}},
	{Canonical: AWGParamHeaderProtectionKey, Spellings: []string{"hpkey", "headerprotectionkey"}},
	{Canonical: AWGParamRandomTrailers, Spellings: []string{"randomtrailers"}},
	{Canonical: AWGParamDisableCookies, Spellings: []string{"disablecookies"}},
}

// awgExplicitObfuscationParameters names the parameters whose presence proves
// an explicit obfuscation configuration even when the primary extractor keys
// (H1, H2, S1, S2) are absent. The set is named by parameter, not by spelling:
// every stored spelling resolves through the table above.
var awgExplicitObfuscationParameters = []string{
	AWGParamUnderloadMagicHeader,
	AWGParamTransportMagicHeader,
	AWGParamCookieReplyJunkSize,
	AWGParamTransportJunkSize,
	AWGParamJunkPacketCount,
	AWGParamJunkPacketMinSize,
	AWGParamJunkPacketMaxSize,
	AWGParamHeaderProtectionKey,
}

// anyAWGParameterPresent reports whether the record carries any spelling of one
// of the named parameters.
func anyAWGParameterPresent(awgParams any, parameters []string) bool {
	for _, name := range parameters {
		if _, ok := getMapParamValue(awgParams, AWGParameterKeys(name)...); ok {
			return true
		}
	}
	return false
}

// AWGExplicitObfuscationParameters returns the parameters whose presence proves
// an explicit obfuscation configuration even when the primary extractor keys
// (H1, H2, S1, S2) are absent.
func AWGExplicitObfuscationParameters() []string {
	return append([]string(nil), awgExplicitObfuscationParameters...)
}

// AWGParameters returns the parameters the saved server configuration proves.
// The slice is copied so a caller cannot rewrite the shared definition.
func AWGParameters() []AWGParameter {
	params := make([]AWGParameter, len(awgParameters))
	copy(params, awgParameters)
	return params
}

// AWGParameterKeys returns every stored key spelling for the named parameter,
// canonical spelling first. It returns nil for a name the table does not define
// rather than inventing a spelling.
func AWGParameterKeys(canonical string) []string {
	for _, param := range awgParameters {
		if param.Canonical != canonical {
			continue
		}
		keys := make([]string, 0, 1+len(param.Spellings))
		keys = append(keys, param.Canonical)
		return append(keys, param.Spellings...)
	}
	return nil
}

// NormalizeAWGParameterKey reduces a stored key to the form readers compare:
// case and the separators this codebase treats as insignificant are removed, so
// HeaderProtectionKey, header_protection_key, headerprotectionkey and
// header-protection-key are one spelling. A reader and a writer that both
// normalize cannot disagree about which parameter a stored key names.
func NormalizeAWGParameterKey(key string) string {
	return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
}
