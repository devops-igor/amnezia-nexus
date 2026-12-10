package awg

// awgVerifiedParameter is one parameter the saved server configuration proves,
// together with every metadata spelling the panel stores it under.
type awgVerifiedParameter struct {
	value     string
	spellings []string
}

// awgVerifiedServerParameters returns the parameters the verified remote
// configuration proves and the metadata spellings each of them is stored under.
//
// The saved server configuration is the installation's own statement of what it
// serves: the interface MTU and listen port, the obfuscation packet sizes and
// magic headers, and the AWG 3.x header protection key, random-trailer and
// cookie settings. Each is read back from that file, so a stored record that
// disagrees with it describes an installation nobody is serving — while the
// install handler persists that record as the installed server and backend
// attachment and reachability checks read it back.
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
		{port, []string{"port"}},
		{params.MTU, []string{"mtu"}},
		{params.JunkPacketCount, []string{"junk_packet_count", "Jc"}},
		{params.JunkPacketMinSize, []string{"junk_packet_min_size", "Jmin"}},
		{params.JunkPacketMaxSize, []string{"junk_packet_max_size", "Jmax"}},
		{params.InitPacketJunkSize, []string{"init_packet_junk_size", "S1"}},
		{params.ResponsePacketJunkSize, []string{"response_packet_junk_size", "S2"}},
		{params.CookieReplyPacketJunkSize, []string{"cookie_reply_packet_junk_size"}},
		{params.TransportPacketJunkSize, []string{"transport_packet_junk_size"}},
		{params.InitPacketMagicHeader, []string{"init_packet_magic_header", "H1"}},
		{params.ResponsePacketMagicHeader, []string{"response_packet_magic_header", "H2"}},
		{params.UnderloadPacketMagicHeader, []string{"underload_packet_magic_header", "H3"}},
		{params.TransportPacketMagicHeader, []string{"transport_packet_magic_header", "H4"}},
		{params.HeaderProtectionKey, []string{"header_protection_key", "HeaderProtectionKey"}},
		{params.RandomTrailers, []string{"random_trailers"}},
		{params.DisableCookies, []string{"disable_cookies"}},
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

// refreshVerifiedAWGParameters makes the stored record describe the installation
// that was just verified: every parameter the saved configuration proves takes
// the value it proves, and a parameter the configuration does not carry is
// removed instead of being left behind by an earlier installation. Everything
// outside that set — the client-only CPS blobs and client addressing listed on
// awgVerifiedServerParameters — is untouched.
func refreshVerifiedAWGParameters(meta map[string]any, existing *awgExistingInstallation) {
	containers := awgMetadataContainers(meta)
	for _, param := range awgVerifiedServerParameters(existing.Params, existing.Port) {
		for _, key := range param.spellings {
			for _, container := range containers {
				if param.value != "" {
					container[key] = param.value
					continue
				}
				delete(container, key)
			}
		}
	}
}
