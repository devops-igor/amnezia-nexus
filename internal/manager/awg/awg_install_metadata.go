package awg

import "github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"

// awgVerifiedParameter is one parameter the saved server configuration proves,
// named by the canonical key health.AWGParameters defines for it.
type awgVerifiedParameter struct {
	value     string
	parameter string
}

// awgVerifiedServerParameters returns the parameters the verified remote
// configuration proves.
//
// The saved server configuration is the installation's own statement of what it
// serves: the interface MTU and listen port, the obfuscation packet sizes and
// magic headers, and the AWG 3.x header protection key, random-trailer and
// cookie settings. Each is read back from that file, so a stored record that
// disagrees with it describes an installation nobody is serving — while the
// install handler persists that record as the installed server and backend
// attachment and reachability checks read it back.
//
// Each parameter is named by its canonical key in the shared parameter table
// rather than by a hand-written list of spellings: health.AWGParameterKeys
// returns every spelling the panel's readers resolve that parameter from, so a
// refresh cannot update one spelling while a reader still resolves another.
//
// The fields this list omits cannot come from the remote at all, so they are
// preserved from the stored record rather than refreshed:
//
//   - i1-i5 and content_padding_addition are client-only: RenderServerConfig
//     never writes them into the server configuration and ParseServerConfig
//     never reads them back, so the panel's copy is their only source.
//   - subnet_address, subnet_cidr, subnet_ip, dns1 and dns2 describe the
//     client addressing the panel allocates, not what the container serves.
//
// Port and public_key are the installation's identity: the port is passed in as
// the canonical verified listen port rather than the saved spelling, and the
// caller writes the public key separately.
func awgVerifiedServerParameters(params *AWGParams, port string) []awgVerifiedParameter {
	return []awgVerifiedParameter{
		{port, health.AWGParamPort},
		{params.MTU, health.AWGParamMTU},
		{params.JunkPacketCount, health.AWGParamJunkPacketCount},
		{params.JunkPacketMinSize, health.AWGParamJunkPacketMinSize},
		{params.JunkPacketMaxSize, health.AWGParamJunkPacketMaxSize},
		{params.InitPacketJunkSize, health.AWGParamInitPacketJunkSize},
		{params.ResponsePacketJunkSize, health.AWGParamResponsePacketJunkSize},
		{params.CookieReplyPacketJunkSize, health.AWGParamCookieReplyJunkSize},
		{params.TransportPacketJunkSize, health.AWGParamTransportJunkSize},
		{params.InitPacketMagicHeader, health.AWGParamInitMagicHeader},
		{params.ResponsePacketMagicHeader, health.AWGParamResponseMagicHeader},
		{params.UnderloadPacketMagicHeader, health.AWGParamUnderloadMagicHeader},
		{params.TransportPacketMagicHeader, health.AWGParamTransportMagicHeader},
		{params.HeaderProtectionKey, health.AWGParamHeaderProtectionKey},
		{params.RandomTrailers, health.AWGParamRandomTrailers},
		{params.DisableCookies, health.AWGParamDisableCookies},
	}
}

// awgMetadataContainers returns the maps an AWG record carries parameters in:
// the record itself and the two nested parameter maps consumers read. A
// container the record does not have stays absent rather than being invented.
func awgMetadataContainers(meta map[string]any) []map[string]any {
	containers := make([]map[string]any, 0, 3)
	containers = append(containers, meta)
	for _, key := range []string{"awg_params", "params"} {
		if nested, ok := meta[key].(map[string]any); ok && nested != nil {
			containers = append(containers, nested)
		}
	}
	return containers
}

// ensureAWGParameterContainer returns the nested parameter map the record's
// consumers read, creating it from the record's own entries when the record does
// not carry one.
//
// A record can be present, nonempty and still have no parameter container: the
// server-status writer persists an installed marker with the identity it
// discovered, and when its separate saved-configuration read fails it writes the
// flat marker alone. Records written before the nested maps existed are flat in
// the same way.
//
// Backend attachment, device rendering, client content-padding and
// reachability select awg_params and nothing else (vpn.resolveServerAWGParams,
// vpn.restoreBackendDevices and vpn.resolveBackendCredentials), while health
// and the orchestrator probe fall back to the flat record. Refreshing only the
// containers a record already has therefore leaves the verified wire settings
// where the device never looks: the install reports success, and the resumed
// device is rendered with default headers and no header-protection key.
//
// The container is seeded from the record's own entries, so the client-only
// material no saved configuration can carry (the I1-I5 mimicry blobs, content
// padding and client addressing) stays readable through the same map, and the
// refresh that follows replaces every verified wire parameter in it. A record
// that carries only the legacy params container gets that container under the
// canonical key too, so no consumer is left reading a map the others do not.
//
// The record and the effective map do NOT hold the same facts, and the preshared
// key is where they differ. The record's flat scope is where the status writer
// keeps the server's preshared key artifact (read from the container's
// wireguard_psk.key), which client configuration uses; the effective map is what
// the managed data peer is dialed with, and that peer is registered on the
// server with a caller-supplied public key and no preshared key. Seeding every
// flat entry into the map therefore hands the device a credential the peer it
// registered cannot answer, and the handshake fails on an installation the
// install just verified. The excluded keys are not a list kept here: they are
// the spellings the device renderer resolves a peer preshared key from
// (health.AWGPeerPresharedKeySpellings, matched by the same normalizer the
// renderer matches with), so a stored spelling the renderer would pick up — a
// separator or case variant, or a spelling added to that definition later — is
// a spelling this copy refuses. A stored artifact under a key the renderer does
// not resolve as that credential cannot break the peer by construction.
func ensureAWGParameterContainer(meta map[string]any) map[string]any {
	for _, key := range []string{"awg_params", "params"} {
		if nested, ok := meta[key].(map[string]any); ok && nested != nil {
			meta["awg_params"] = nested
			return nested
		}
	}
	nested := make(map[string]any, len(meta)+1)
	for key, value := range meta {
		if key == "awg_params" || key == "params" {
			continue
		}
		if health.IsAWGPeerPresharedKey(key) {
			continue
		}
		nested[key] = value
	}
	meta["awg_params"] = nested
	return nested
}

// dropPeerPresharedKey removes a peer preshared key from the nested parameter
// maps the peer consumers read, leaving the record's own scope untouched: the
// credential stays where the status writer and client configuration keep it, and
// the managed data peer — registered without one — is not configured with it.
//
// A nested map can already carry one: a record persisted by a build that
// promoted it, a restored legacy protocol map, or a hand-edited settings map.
// The refresh below owns the effective map, so this is where the peer contract
// is enforced rather than left to whoever wrote that row.
func dropPeerPresharedKey(meta map[string]any) {
	for _, key := range []string{"awg_params", "params"} {
		nested, ok := meta[key].(map[string]any)
		if !ok || nested == nil {
			continue
		}
		for stored := range nested {
			if health.IsAWGPeerPresharedKey(stored) {
				delete(nested, stored)
			}
		}
	}
}

// refreshVerifiedAWGParameters makes the stored record describe the installation
// that was just verified: every parameter the saved configuration proves takes
// the value it proves, and a parameter the configuration does not carry is
// removed instead of being left behind by an earlier installation. Everything
// outside that set — the client-only CPS blobs and client addressing listed on
// awgVerifiedServerParameters — is untouched.
func refreshVerifiedAWGParameters(meta map[string]any, existing *awgExistingInstallation) {
	dropPeerPresharedKey(meta)
	containers := awgMetadataContainers(meta)
	for _, param := range awgVerifiedServerParameters(existing.Params, existing.Port) {
		refreshVerifiedAWGParameter(containers, param)
	}
}

// refreshVerifiedAWGParameter makes every stored spelling of one verified
// parameter agree with the value the saved configuration proves, or removes them
// all when that configuration does not carry the parameter.
//
// The spellings are the ones the panel's readers resolve, taken from
// health.AWGParameterKeys, and a stored key is matched after normalization: a
// record cannot keep a legacy alias (hpkey, listenport, randomtrailers) that a
// reader still resolves while the refresh updated only the spelling this
// producer writes. The canonical spelling is written whenever the parameter is
// present, because some readers look it up by that exact key.
func refreshVerifiedAWGParameter(containers []map[string]any, param awgVerifiedParameter) {
	spellings := health.AWGParameterKeys(param.parameter)
	owned := make(map[string]struct{}, len(spellings))
	for _, spelling := range spellings {
		owned[health.NormalizeAWGParameterKey(spelling)] = struct{}{}
	}
	for _, container := range containers {
		for key := range container {
			if _, agreed := owned[health.NormalizeAWGParameterKey(key)]; !agreed {
				continue
			}
			if param.value == "" {
				delete(container, key)
				continue
			}
			container[key] = param.value
		}
		if param.value != "" {
			container[param.parameter] = param.value
		}
	}
}
