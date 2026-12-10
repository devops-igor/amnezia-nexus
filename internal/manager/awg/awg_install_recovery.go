package awg

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func preserveAWGInstallation(params map[string]any) bool {
	for _, key := range []string{"preserve_containers", "reconcile", "preserve_identity"} {
		if enabled, _ := parseBoolParam(params[key]); enabled {
			return true
		}
	}
	return false
}

// ErrAWGInstallIntentConflict reports that an install request asks for settings
// that differ from the AWG installation already present on the server. An
// install never replaces an existing installation, so the request is refused
// before any identity material is generated or any container is removed, and
// the error names the supported actions for changing an installed server.
var ErrAWGInstallIntentConflict = errors.New("AWG installation settings differ from the request")

// awgInstalledSettingsAction names the panel control that applies a setting the
// saved configuration carries: the server's Config view, whose Save button runs
// the transactional configuration save with rollback and identity
// reconciliation. It is named by what the operator sees rather than by a
// request path, because the shared error sanitizer treats "/a/b" text as a
// filesystem path and replaces it with "***": a path written into this guidance
// reached the operator as an instruction they could not follow.
const awgInstalledSettingsAction = "the Config view on this server: edit the configuration text and click Save"

// awgUninstallAction names the panel control that removes an installed protocol
// so that a later install may create a new installation (new identity, new
// published port). It is described the same way, for the same reason.
const awgUninstallAction = "the Uninstall action on this server"

// awgSettingsChangeGuidance is the supported path for a setting the saved
// configuration carries: the transactional configuration save applies it, and a
// fresh installation is the alternative.
const awgSettingsChangeGuidance = "Apply the change through " + awgInstalledSettingsAction + "; alternatively, remove the protocol through " + awgUninstallAction + " and install it again"

// awgPublishedPortChangeGuidance is the supported path for the listen port. The
// port is published by the container, so the configuration-save path cannot
// change it and naming that path here would offer the operator a route that
// cannot achieve the change.
const awgPublishedPortChangeGuidance = "Remove the protocol through " + awgUninstallAction + " and install it again with the requested port; the listen port is published by the container, so saving the configuration cannot change it"

// awgInstallIntent is the part of an install request that decides the shape of
// the installation it creates: the published listen port, the obfuscation
// profile and whether AWG 3.x header protection is enabled. Random key material
// and generated obfuscation values are deliberately excluded — a repeat request
// generates them anew, so they cannot identify an existing installation. The CPS
// mimicry protocol (awg_cps_protocol) is excluded for the same reason at a
// different layer: it shapes the client-side I1-I5 blobs and never appears in
// the server installation, so it is neither part of the installation's identity
// nor changed by an install.
type awgInstallIntent struct {
	Port             string // canonical decimal listen port
	Profile          string // "lite", "standard" or "pro"
	HeaderProtection bool
}

// awgProfileRange is an inclusive range of values GenerateAWGParams draws a
// profile parameter from.
type awgProfileRange struct{ lo, hi int }

// withHeaderProtectionFloor returns the range the generator can leave behind
// when header protection is enabled: S1-S4 are floored at 12 (the upstream
// header cipher nonce size), and a range entirely below the floor collapses to
// that single value.
func (r awgProfileRange) withHeaderProtectionFloor() awgProfileRange {
	if r.hi < 12 {
		return awgProfileRange{12, 12}
	}
	if r.lo < 12 {
		return awgProfileRange{12, r.hi}
	}
	return r
}

// awgProfileGenerationRanges records, per profile, the inclusive ranges
// GenerateAWGParams draws its obfuscation values from, plus the MTU that
// distinguishes the pro profile.
//
// These ranges exist because the profile NAME is not persisted in the saved
// configuration while the values it produced are. An install request is
// therefore compared with an installation by asking whether the installation's
// values are ones the requested profile generates. A value outside every
// documented range (a legacy or operator-edited installation) is not treated as
// matching: the refusal keeps identity intact rather than replacing it, and the
// answering paths named in the refusal remain available.
var awgProfileGenerationRanges = map[string]struct {
	jc   awgProfileRange
	jmin awgProfileRange
	s1   awgProfileRange
	s3   awgProfileRange
	s4   awgProfileRange
	mtu  string
}{
	"lite": {
		jc: awgProfileRange{3, 5}, jmin: awgProfileRange{5, 15},
		s1: awgProfileRange{97, 107}, s3: awgProfileRange{16, 26}, s4: awgProfileRange{4, 10},
		mtu: "1280",
	},
	"standard": {
		jc: awgProfileRange{5, 8}, jmin: awgProfileRange{30, 80},
		s1: awgProfileRange{30, 80}, s3: awgProfileRange{15, 32}, s4: awgProfileRange{12, 20},
		mtu: "1280",
	},
	"pro": {
		jc: awgProfileRange{4, 16}, jmin: awgProfileRange{50, 256},
		s1: awgProfileRange{15, 150}, s3: awgProfileRange{8, 64}, s4: awgProfileRange{6, 31},
		mtu: "1320",
	},
}

// awgInstallIntentConflict builds the typed refusal for one differing setting.
//
// observed and requested are complete phrases the caller assembles only from
// values this code validated or generated: canonical decimal numbers, the two
// enabled words, profile labels and profile ranges. Text read from the managed
// node is never interpolated, because the refusal is rendered in the operator's
// panel and a compromised node would otherwise be able to put arbitrary text —
// including markup the browser may parse — into the panel's origin. An
// observation this code cannot read is therefore described, not repeated.
func awgInstallIntentConflict(observed, requested, guidance string) error {
	return fmt.Errorf("%w: the installed AWG server %s, but this install request %s; an install never replaces an existing installation. %s",
		ErrAWGInstallIntentConflict, observed, requested, guidance)
}

// awgObservedNumber renders a numeric value read from an installation as the
// canonical decimal spelling it denotes. ok is false for anything that is not an
// integer this code can name; a caller must then describe the observation
// without repeating it, since the text came from the managed node.
func awgObservedNumber(raw string) (string, bool) {
	parsed, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return strconv.Itoa(parsed), true
}

// awgIntentMismatch reports a typed refusal when the saved configuration does
// not describe the requested intent, and nil when it does.
func awgIntentMismatch(existing *awgExistingInstallation, want awgInstallIntent) error {
	if existing.Port != want.Port {
		return awgInstallIntentConflict(
			"has the listen port "+existing.Port,
			"asks for the listen port "+want.Port,
			awgPublishedPortChangeGuidance)
	}
	installedHP := strings.TrimSpace(existing.Values["header_protection_key"]) != ""
	if installedHP != want.HeaderProtection {
		return awgInstallIntentConflict(
			"has header protection "+awgEnabledWord(installedHP),
			"asks for header protection "+awgEnabledWord(want.HeaderProtection),
			awgSettingsChangeGuidance)
	}
	if wantMTU := awgProfileMTU(want.Profile); existing.Values["mtu"] != wantMTU {
		if observed, ok := awgObservedNumber(existing.Values["mtu"]); ok {
			return awgInstallIntentConflict("has MTU "+observed, "asks for MTU "+wantMTU, awgSettingsChangeGuidance)
		}
		return awgInstallIntentConflict("has an MTU value this code cannot read", "asks for MTU "+wantMTU, awgSettingsChangeGuidance)
	}
	if label, value, fits := awgParamsFitProfile(existing.Values, want.Profile, want.HeaderProtection); !fits {
		r := awgProfileFieldRange(want.Profile, label, want.HeaderProtection)
		requested := fmt.Sprintf("asks for obfuscation parameter %s within %d-%d (%s profile)", label, r.lo, r.hi, want.Profile)
		if observed, ok := awgObservedNumber(value); ok {
			return awgInstallIntentConflict("has obfuscation parameter "+label+" "+observed, requested, awgSettingsChangeGuidance)
		}
		return awgInstallIntentConflict("has a value for obfuscation parameter "+label+" this code cannot read", requested, awgSettingsChangeGuidance)
	}
	return nil
}

func awgEnabledWord(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "disabled"
}

// awgProfileMTU is the interface MTU GenerateAWGParams pins for a profile. The
// saved configuration always records it, and it is what distinguishes the pro
// profile, whose obfuscation ranges overlap the other two.
func awgProfileMTU(profile string) string {
	if profile == "pro" {
		return "1320"
	}
	return "1280"
}

// awgParamsFitProfile reports the first generated obfuscation value in the
// saved configuration that the requested profile would not have produced. S2 is
// excluded deliberately: it is derived from S1 to satisfy the anti-collision
// rules and may legitimately sit outside the profile's draw range.
func awgParamsFitProfile(values map[string]string, profile string, headerProtection bool) (label, value string, fits bool) {
	checks := []struct {
		key   string
		label string
	}{
		{"junk_packet_count", "Jc"},
		{"junk_packet_min_size", "Jmin"},
		{"init_packet_junk_size", "S1"},
		{"cookie_reply_packet_junk_size", "S3"},
		{"transport_packet_junk_size", "S4"},
	}
	for _, check := range checks {
		r := awgProfileFieldRange(profile, check.label, headerProtection)
		raw := strings.TrimSpace(values[check.key])
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < r.lo || parsed > r.hi {
			return check.label, raw, false
		}
	}
	return "", "", true
}

func awgProfileFieldRange(profile, label string, headerProtection bool) awgProfileRange {
	ranges := awgProfileGenerationRanges[profile]
	var r awgProfileRange
	switch label {
	case "Jc":
		return ranges.jc
	case "Jmin":
		return ranges.jmin
	case "S1":
		r = ranges.s1
	case "S3":
		r = ranges.s3
	default:
		r = ranges.s4
	}
	if headerProtection {
		r = r.withHeaderProtectionFloor()
	}
	return r
}

// awgExistingInstallation is the read-only result of inspecting the host: the
// single AWG container, its docker state and what its saved configuration says.
type awgExistingInstallation struct {
	Container string
	State     string
	Config    string
	PublicKey string
	Params    *AWGParams
	Values    map[string]string // parsed saved configuration
	Port      string            // canonical saved listen port
}

// awgInstalledContainerName returns the single AWG container docker lists on the
// host, or "" when it lists none. More than one candidate, or a name that is not
// a valid AWG container name, is ambiguous and never resolved by guessing.
func awgInstalledContainerName(ctx context.Context, client ssh.SSHClient) (string, error) {
	out, _, code, err := client.RunSudoCommand(ctx, "docker ps -a --filter name=amnezia-awg --format '{{.Names}}'")
	if err != nil || code != 0 {
		return "", errors.New("cannot determine existing AWG installations")
	}
	names := strings.Fields(out)
	if len(names) == 0 {
		return "", nil
	}
	if len(names) != 1 || !IsValidContainerName(names[0]) || !strings.HasPrefix(names[0], "amnezia-awg") {
		return "", errors.New("ambiguous AWG container selection")
	}
	return names[0], nil
}

// awgFreshHostIsProvable confirms that a host which lists no AWG container also
// holds no durable identity evidence. Only such a host may be initialized: host
// remnants or a metadata record can outlive an interrupted or deleted container,
// so neither is evidence that a new identity is wanted. Both refusals name the
// uninstall path, which clears the record and the remnants so a later install may
// create a new installation.
func awgFreshHostIsProvable(ctx context.Context, client ssh.SSHClient, server *models.Server) error {
	if _, exists := server.Protocols["awg"]; exists {
		return fmt.Errorf("existing AWG metadata but no container; an install never replaces an existing installation. If this installation is gone, remove the protocol through %s and install it again", awgUninstallAction)
	}
	remnants, _, code, err := client.RunSudoCommand(ctx, "if [ -d /opt/amnezia ]; then find /opt/amnezia -type f \\( -name '*wg0.conf' -o -name 'wireguard_server_private_key.key' \\) -print; fi")
	if err != nil || code != 0 || strings.TrimSpace(remnants) != "" {
		return fmt.Errorf("cannot establish a fresh AWG installation; refusing identity replacement. Remove the protocol through %s and install it again to create a new installation", awgUninstallAction)
	}
	return nil
}

// awgContainerState returns the docker state of an existing AWG container. A
// state that this code cannot reason about is refused rather than treated as
// stopped or as absent.
func awgContainerState(ctx context.Context, client ssh.SSHClient, name string) (string, error) {
	state, _, code, err := client.RunSudoCommand(ctx, fmt.Sprintf("docker inspect -f '{{.State.Status}}' %s", ssh.EscapeShellArg(name)))
	if err != nil || code != 0 {
		return "", errors.New("cannot inspect existing AWG container")
	}
	state = strings.TrimSpace(state)
	switch state {
	case "running", "exited", "created":
		return state, nil
	default:
		return "", errors.New("existing AWG container is not in a recoverable state")
	}
}

// inspectExistingAWGInstallation lists and inspects the AWG containers on the
// host without changing anything.
//
// It returns (nil, nil) only when the host holds no container and no durable
// identity evidence, which is the only state an install may initialize. Every
// other unreadable or ambiguous state is an error: a failed inspection is never
// evidence that no installation exists.
//
// Both the preserved install path and the ordinary install path decide from
// this one inspection, so the two cannot disagree about what the host holds.
func (m *AWGManager) inspectExistingAWGInstallation(ctx context.Context, client ssh.SSHClient, server *models.Server) (*awgExistingInstallation, error) {
	name, err := awgInstalledContainerName(ctx, client)
	if err != nil {
		return nil, err
	}
	if name == "" {
		if err := awgFreshHostIsProvable(ctx, client, server); err != nil {
			return nil, err
		}
		return nil, nil
	}
	state, err := awgContainerState(ctx, client, name)
	if err != nil {
		return nil, err
	}
	conf, err := m.readInstalledAWGConfig(ctx, client, name)
	if err != nil {
		return nil, err
	}
	pub, params, err := installedAWGMetadata(conf)
	if err != nil {
		return nil, err
	}
	values, _, _ := ParseServerConfig(conf)
	port, err := canonicalAWGListenPort(values["port"])
	if err != nil {
		return nil, errors.New("invalid saved AWG listen port")
	}
	return &awgExistingInstallation{
		Container: name,
		State:     state,
		Config:    conf,
		PublicKey: pub,
		Params:    params,
		Values:    values,
		Port:      port,
	}, nil
}

// recoverAWGInstallation runs before random parameter/key generation. The remote
// interface lock serializes it with peer/config changes, without holding m.mu
// during SSH I/O. Never infer "fresh" from an unsuccessful inspect or read.
func (m *AWGManager) recoverAWGInstallation(ctx context.Context, client ssh.SSHClient, server *models.Server) (bool, error) {
	existing, err := m.inspectExistingAWGInstallation(ctx, client, server)
	if err != nil {
		return false, err
	}
	if existing == nil {
		return false, nil
	}
	if existing.State != "running" {
		if _, _, code, err := client.RunSudoCommand(ctx, "docker start "+ssh.EscapeShellArg(existing.Container)); err != nil || code != 0 {
			return false, errors.New("failed to start existing AWG container")
		}
	}
	if err := m.verifyInstalledAWGRuntime(ctx, client, existing.Container, existing.Config); err != nil {
		return false, err
	}
	// Replace only AWG metadata, so stale optional fields (e.g. a prior HP key)
	// cannot survive when the actual saved installation uses AWG 2.x semantics.
	delete(server.Protocols, "awg")
	populateAWGServerProtocols(server, existing.PublicKey, existing.Params.Port, existing.Params)
	m.setCachedContainerForClient(client, existing.Container)
	return true, nil
}

// reconcileExistingAWGInstallation decides whether an install request must
// initialize a new installation or reconcile with the one the host already
// holds. A nil error with reconciled=true means the request describes the
// installed server and that server was verified in place, so the caller must
// not generate identity, upload configuration, remove the container or replace
// it. A nil error with reconciled=false means the host holds no installation
// and the caller may initialize one.
//
// A request that differs from the installation is refused with
// ErrAWGInstallIntentConflict: replacing a live server to satisfy a changed
// request would rotate its identity and drop its peers.
//
// The only mutation on the reconciled path is starting a stopped container whose
// saved configuration already matches the request, which applies that saved
// configuration instead of replacing it. A running interface that disagrees with
// the saved configuration is left untouched and reported: re-applying it here
// could silently drop peers that only the live interface holds, so repairing
// that disagreement is not this path's decision.
func (m *AWGManager) reconcileExistingAWGInstallation(
	ctx context.Context,
	client ssh.SSHClient,
	server *models.Server,
	want awgInstallIntent,
) (reconciled bool, err error) {
	existing, err := m.inspectExistingAWGInstallation(ctx, client, server)
	if err != nil {
		return false, err
	}
	if existing == nil {
		return false, nil
	}
	if err := awgIntentMismatch(existing, want); err != nil {
		return false, err
	}

	if verifyErr := m.startAndVerifyExistingInstallation(ctx, client, existing); verifyErr != nil {
		return false, fmt.Errorf("the existing AWG installation does not match the configuration saved in its container and was left untouched; remove the protocol through %s and install it again to rebuild the installation: %w",
			awgUninstallAction, verifyErr)
	}
	// Saved configuration and the running interface agreeing only proves what
	// the container serves. It does not prove Docker forwards that UDP port to
	// the container on the address clients are told to use, so convergence is
	// reported only after the published mapping agrees too.
	if err := m.verifyPublishedAWGPort(ctx, client, existing.Container, existing.Port, server.Host); err != nil {
		return false, err
	}

	keepAWGMetadataForInstallation(server, existing)
	m.setCachedContainerForClient(client, existing.Container)
	return true, nil
}

// startAndVerifyExistingInstallation brings a stopped container up and proves the
// running interface matches the configuration saved in that container.
//
// A container this call started needs the same bounded, read-only wait a fresh
// install uses while its entrypoint brings the interface up. A container that
// was already running is observed once: a stable disagreement is reported
// rather than waited out, because waiting cannot repair it and re-applying the
// saved configuration could silently drop peers only the live interface holds.
func (m *AWGManager) startAndVerifyExistingInstallation(ctx context.Context, client ssh.SSHClient, existing *awgExistingInstallation) error {
	started := false
	if existing.State != "running" {
		if _, _, code, err := client.RunSudoCommand(ctx, "docker start "+ssh.EscapeShellArg(existing.Container)); err != nil || code != 0 {
			return errors.New("failed to start the existing AWG container")
		}
		started = true
	}
	if started {
		return m.waitForFreshAWGRuntime(ctx, client, existing.Container, existing.Config)
	}
	return m.verifyInstalledAWGRuntime(ctx, client, existing.Container, existing.Config)
}

// ErrAWGInstallPortNotPublished reports that the AWG container on the host does
// not publish the UDP port its saved and live configuration serve.
var ErrAWGInstallPortNotPublished = errors.New("the installed AWG container does not publish its listen port")

// ErrAWGInstallAddressNotPublished reports that the AWG container publishes its
// listen port, but only on a host address that does not cover the address the
// panel advertises for the server, so clients cannot reach the installation
// where they are told to connect.
var ErrAWGInstallAddressNotPublished = errors.New("the installed AWG container does not publish its listen port on the advertised address")

// ErrAWGInstallAddressUnverified reports that the AWG container publishes its
// listen port, but the panel advertises the server by a hostname it does not
// resolve and the publication does not serve both address families, so this
// check cannot establish that the advertised endpoint is reachable. It is a
// refusal, not a claim of a known mismatch: publishing only one family may serve
// a single-family name, and an installation must not be reported as complete on
// evidence that does not exist.
var ErrAWGInstallAddressUnverified = errors.New("the installed AWG container's publication cannot be shown to cover the hostname this server advertises")

// awgPublishedAddressChangeGuidance names what can make the publication cover
// the advertised address. Reinstalling is deliberately not named: a host whose
// Docker daemon restricts the address published ports bind to would reproduce
// the same binding, so a reinstall is not a route that can achieve this change.
const awgPublishedAddressChangeGuidance = "Publish the port on the address clients are told to use on the Docker host (a host-wide Docker setting can restrict the default publication address), or correct the address this server advertises in the panel"

// awgPublishedHostnameChangeGuidance names what makes a publication verifiable
// for a server the panel advertises by a hostname. A reinstall is deliberately
// not named for the same reason as above: it reproduces the host's publication,
// which is what this check could not verify. Only both families, or a literal
// advertised address, let the publication be matched to the endpoint.
const awgPublishedHostnameChangeGuidance = "Publish the port on both IPv4 and IPv6 on the Docker host, or advertise this server by a literal IPv4 or IPv6 address so the publication can be checked against it"

// awgContainerPortBinding is one entry of Docker's NetworkSettings.Ports map for
// a container port: the host address and port Docker forwards to it.
type awgContainerPortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// awgPublicationStatus classifies a container's UDP publication for one listen
// port and the address the panel advertises for the server.
type awgPublicationStatus int

const (
	// awgPublicationUnknown is the zero value: the mapping could not be read.
	awgPublicationUnknown awgPublicationStatus = iota
	// awgPublicationPublished means the port is forwarded to the address clients
	// are told to use.
	awgPublicationPublished
	// awgPublicationMissing means the container publishes no mapping for the port.
	awgPublicationMissing
	// awgPublicationWrongPort means a mapping exists but forwards a different
	// host port, so the port clients are told to use is not the one listened on.
	awgPublicationWrongPort
	// awgPublicationWrongAddress means the port is forwarded on the same host
	// port, but on an address that does not cover the advertised one.
	awgPublicationWrongAddress
	// awgPublicationAddressUnverified means the port is forwarded on the same
	// host port, but the advertised address is an unresolved name and the
	// publication does not serve both address families, so this check cannot
	// establish that clients reach it.
	awgPublicationAddressUnverified
)

// awgBindingCoverage is what the bindings Docker holds for one container port
// serve: the address families published as a wildcard, and the concrete host
// addresses bound. An empty HostIp is Docker's spelling of a publication on
// every host address, so it serves both families.
type awgBindingCoverage struct {
	ipv4Wildcard bool
	ipv6Wildcard bool
	addresses    []net.IP
}

// awgPublicationBindingCoverage collects what the bindings serve. An address
// this code cannot read establishes nothing and is ignored, never counted as
// coverage.
func awgPublicationBindingCoverage(bindings []awgContainerPortBinding) awgBindingCoverage {
	var coverage awgBindingCoverage
	for _, binding := range bindings {
		hostIP := strings.TrimSpace(binding.HostIP)
		if hostIP == "" {
			coverage.ipv4Wildcard, coverage.ipv6Wildcard = true, true
			continue
		}
		bound := net.ParseIP(strings.Trim(hostIP, "[]"))
		if bound == nil {
			continue
		}
		if !bound.IsUnspecified() {
			coverage.addresses = append(coverage.addresses, bound)
			continue
		}
		if bound.To4() != nil {
			coverage.ipv4Wildcard = true
		} else {
			coverage.ipv6Wildcard = true
		}
	}
	return coverage
}

// awgPublicationAddressStatus reports how the bindings Docker holds for the
// container's UDP port relate to the address the panel advertises for the
// server. Only an established coverage is reported as published; an unresolved
// advertised name whose coverage cannot be established is unverified, never
// assumed.
//
// Docker spells a publication on every host address as an empty HostIp, and one
// entry per address family otherwise: 0.0.0.0 is every IPv4 address and :: is
// every IPv6 address. A literal advertised address is therefore covered by a
// binding to that same address or by a wildcard for its family.
//
// A hostname is the case this rule exists for. The check holds no resolution
// result, so the family clients will reach cannot be narrowed: an AAAA-only name
// against an IPv4-only publication is a deployment whose advertised endpoint is
// unusable, and the reverse has the same error. Only a publication that serves
// both families — an empty binding, or a wildcard for IPv4 and one for IPv6 —
// can be shown to serve an unresolved name. A single-family wildcard, and any
// concrete binding, is unverified rather than covered: absence of a literal
// parse is not evidence of coverage.
func awgPublicationAddressStatus(bindings []awgContainerPortBinding, advertised string) awgPublicationStatus {
	coverage := awgPublicationBindingCoverage(bindings)
	advertisedIP := net.ParseIP(strings.Trim(strings.TrimSpace(advertised), "[]"))
	if advertisedIP == nil {
		if coverage.ipv4Wildcard && coverage.ipv6Wildcard {
			return awgPublicationPublished
		}
		return awgPublicationAddressUnverified
	}
	if advertisedIP.To4() != nil {
		if coverage.ipv4Wildcard {
			return awgPublicationPublished
		}
	} else if coverage.ipv6Wildcard {
		return awgPublicationPublished
	}
	for _, bound := range coverage.addresses {
		if bound.Equal(advertisedIP) {
			return awgPublicationPublished
		}
	}
	return awgPublicationWrongAddress
}

// awgCheckUDPPublication reports how Docker's port map for the container
// publishes the host UDP port the installation serves, measured against the
// address the panel advertises for that server.
//
// The panel's own deployment is a one-to-one publication, so a missing key, a
// binding to another host port or an unreadable host port mean the installation
// is not served where its configuration and clients expect it. The host port is
// still required to agree on every entry; the advertised address is then decided
// over every agreeing entry together, because Docker lists an entry per address
// family and a dual-stack publication legitimately carries both a wildcard IPv4
// and a wildcard IPv6 binding. An unreadable mapping is an error, never evidence
// that the port is published.
func awgCheckUDPPublication(raw, port, advertised string) (awgPublicationStatus, error) {
	var ports map[string][]awgContainerPortBinding
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &ports); err != nil {
		return awgPublicationUnknown, errors.New("cannot parse the published AWG port mapping")
	}
	bindings := ports[port+"/udp"]
	if len(bindings) == 0 {
		return awgPublicationMissing, nil
	}
	agreeing := make([]awgContainerPortBinding, 0, len(bindings))
	for _, binding := range bindings {
		hostPort, err := canonicalAWGListenPort(binding.HostPort)
		if err != nil || hostPort != port {
			return awgPublicationWrongPort, nil
		}
		agreeing = append(agreeing, binding)
	}
	return awgPublicationAddressStatus(agreeing, advertised), nil
}

// verifyPublishedAWGPort proves, without changing anything, that the container's
// effective Docker deployment forwards the requested host UDP port to the port
// the container serves, on the address the panel advertises for that server. An
// installation can serve a new listen port in its saved and live configuration
// while Docker still publishes the port the container was created with — the
// configuration-save path rewrites the file and re-applies it, never the
// container's bindings — and it can publish on a host address that does not
// cover the advertised one, so the readbacks that prove configuration alone
// would report a convergence that no client can reach. An unreadable mapping is
// a failure too: it is not evidence that the port is published, and an advertised
// hostname the check cannot resolve is reported as unverified rather than
// assumed reachable through whichever family happened to be published.
func (m *AWGManager) verifyPublishedAWGPort(ctx context.Context, client ssh.SSHClient, name, port, advertised string) error {
	// The container serves the port its configuration names, and Docker keys
	// its port map by that number: a request may spell it with leading zeros
	// while the container publishes the canonical value, so compare numbers.
	canonicalPort, err := canonicalAWGListenPort(port)
	if err != nil {
		return err
	}
	port = canonicalPort
	out, _, code, err := client.RunSudoCommand(ctx, fmt.Sprintf("docker inspect -f '{{json .NetworkSettings.Ports}}' %s", ssh.EscapeShellArg(name)))
	if err != nil || code != 0 {
		return errors.New("cannot read the published AWG port mapping")
	}
	status, err := awgCheckUDPPublication(out, port, advertised)
	if err != nil {
		return err
	}
	switch status {
	case awgPublicationPublished:
		return nil
	case awgPublicationWrongAddress:
		return fmt.Errorf("%w: the saved configuration and the running interface use port %s, but the container forwards that port only on a host address that does not cover the address this server advertises for clients. %s",
			ErrAWGInstallAddressNotPublished, port, awgPublishedAddressChangeGuidance)
	case awgPublicationAddressUnverified:
		return fmt.Errorf("%w: the saved configuration and the running interface use port %s, but the container's published UDP mapping does not serve both address families, and this server is advertised by a hostname whose addresses this panel does not resolve. %s",
			ErrAWGInstallAddressUnverified, port, awgPublishedHostnameChangeGuidance)
	default:
		return fmt.Errorf("%w: the saved configuration and the running interface use port %s, but the container's published UDP mapping does not. %s",
			ErrAWGInstallPortNotPublished, port, awgPublishedPortChangeGuidance)
	}
}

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
// Port and public_key are the installation's identity and are handled
// separately by the caller.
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

// keepAWGMetadataForInstallation makes the panel's stored AWG metadata agree
// with the installation that was just verified, without re-deriving it. The
// saved configuration cannot carry the client-side obfuscation blobs (I1-I5) an
// operator may rely on, so rewriting the record from the configuration would
// discard live client material; only a record that is absent (for example after
// a metadata write that never landed) is derived from the installation.
//
// A record that is present is refreshed from the verified remote installation
// rather than kept as it stands: its parameters may describe an installation
// that no longer exists on the host, and this record is what the install handler
// persists as the installed server.
func keepAWGMetadataForInstallation(server *models.Server, existing *awgExistingInstallation) {
	meta, ok := server.Protocols["awg"].(map[string]any)
	if !ok || len(meta) == 0 {
		delete(server.Protocols, "awg")
		populateAWGServerProtocols(server, existing.PublicKey, existing.Params.Port, existing.Params)
		return
	}
	meta["public_key"] = existing.PublicKey
	refreshVerifiedAWGParameters(meta, existing)
	server.Protocols["awg"] = meta
}

// docker cp works for stopped containers too. Read the tar stream on the host;
// pipefail prevents a failed copy from masquerading as a successful empty read.
// No secret-bearing temporary file or config upload is needed.
func (m *AWGManager) readInstalledAWGConfig(ctx context.Context, client ssh.SSHClient, name string) (string, error) {
	script := fmt.Sprintf("set -o pipefail; docker cp %s:%s - | tar -xOf -", ssh.EscapeShellArg(name), ssh.EscapeShellArg(m.configPath()))
	out, _, code, err := client.RunSudoCommand(ctx, "bash -c "+ssh.EscapeShellArg(script))
	if err != nil || code != 0 || strings.TrimSpace(out) == "" {
		return "", errors.New("cannot read saved AWG configuration; refusing to replace it")
	}
	return out, nil
}

// Parse into a zero-valued AWGParams, not AWGParamsFromMap's new-install
// defaults: absent S3/S4 or HP options must remain absent on legacy retries.
func installedAWGMetadata(conf string) (string, *AWGParams, error) {
	if _, err := installedAWGSections(conf); err != nil {
		return "", nil, err
	}
	pub, err := ExtractServerPublicKey(conf)
	if err != nil {
		return "", nil, errors.New("invalid saved AWG server identity")
	}
	values, _, _ := ParseServerConfig(conf)
	port, err := strconv.ParseUint(values["port"], 10, 16)
	if err != nil || port == 0 {
		return "", nil, errors.New("invalid saved AWG listen port")
	}
	valuesAny := make(map[string]any)
	for key, value := range (&AWGParams{}).ToMap() {
		valuesAny[key] = value
	}
	for key, value := range values {
		valuesAny[key] = value
	}
	return pub, AWGParamsFromMap(valuesAny), nil
}

// Preserve disk and live runtime independently; never sync/restart a running
// interface to "repair" divergence, since that could silently remove live peers.
//
// Two representations need a narrow equivalence here. The two AWG 3.x
// header-protection options: a configuration with header protection disabled
// omits them, while the pinned userspace engine reports both from UAPI
// unconditionally, so `awg showconf` prints an explicit "off" for each, and
// omitted and explicit off describe the same effective state. The listen port:
// it is a number, and the engine renders the effective value with %u, so the
// saved spelling with leading zeros and the unpadded readback are the same
// port. Anything else, including "on" against "off" or a different port
// number, still differs.
func (m *AWGManager) verifyInstalledAWGRuntime(ctx context.Context, client ssh.SSHClient, name, saved string) error {
	cmd := fmt.Sprintf("docker exec %s awg showconf awg0", ssh.EscapeShellArg(name))
	live, _, code, err := client.RunSudoCommand(ctx, cmd)
	if err != nil || code != 0 {
		return errors.New("cannot read the running AWG configuration")
	}
	diskSections, err := installedAWGSections(saved)
	if err != nil {
		return err
	}
	liveSections, err := installedAWGSections(live)
	if err != nil {
		return err
	}
	normalizeAWGRuntimeDisabledFlags(diskSections)
	normalizeAWGRuntimeDisabledFlags(liveSections)
	if err := normalizeAWGRuntimeListenPort(diskSections); err != nil {
		return err
	}
	if err := normalizeAWGRuntimeListenPort(liveSections); err != nil {
		return err
	}
	if !reflect.DeepEqual(diskSections, liveSections) {
		return errors.New("saved and live AWG configuration differ")
	}
	return nil
}

// awgRuntimeDisabledFlags are the AWG 3.x options that a header-protection-off
// configuration omits and the pinned userspace readback always reports.
var awgRuntimeDisabledFlags = []string{"randomtrailers", "disablecookies"}

// normalizeAWGRuntimeDisabledFlags folds an explicit "off" into the absent form
// a compatibility-mode configuration uses for these options. It is deliberately
// narrow: "on" is preserved, so an actual on/off disagreement still differs, and
// every other directive is compared verbatim.
func normalizeAWGRuntimeDisabledFlags(sections map[string]map[string]string) {
	iface := sections["[interface]"]
	for _, key := range awgRuntimeDisabledFlags {
		if strings.EqualFold(iface[key], "off") {
			delete(iface, key)
		}
	}
}

// canonicalAWGListenPort reduces a listen port to its decimal identity, which
// is what the pinned userspace engine prints. A port is a number, so a saved
// spelling with leading zeros describes the same port as the engine's unpadded
// readback; a value that is not a usable port is refused rather than folded.
func canonicalAWGListenPort(raw string) (string, error) {
	port, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
	if err != nil || port == 0 {
		return "", errors.New("invalid AWG listen port")
	}
	return strconv.FormatUint(port, 10), nil
}

// normalizeAWGRuntimeListenPort folds a listen port's configured spelling into
// the decimal form the pinned userspace engine prints. The port is a number:
// a saved spelling with leading zeros describes the same port as the engine's
// unpadded "%u" readback. Only this numeric identity is folded, every other
// directive is still compared verbatim by the caller, and a present value that
// is not a valid port is refused rather than treated as equivalent.
func normalizeAWGRuntimeListenPort(sections map[string]map[string]string) error {
	iface := sections["[interface]"]
	if iface == nil {
		return nil
	}
	raw, ok := iface["listenport"]
	if !ok {
		return nil
	}
	port, err := canonicalAWGListenPort(raw)
	if err != nil {
		return errors.New("invalid AWG listen port in the observed configuration")
	}
	iface["listenport"] = port
	return nil
}

// Compare stable wg/awg fields only: awg-quick-only directives aren't returned
// by showconf, while learned endpoints/keepalives must not require rewriting disk.
func installedAWGSections(conf string) (map[string]map[string]string, error) {
	result := make(map[string]map[string]string)
	section := ""
	fields := map[string]string{}
	for _, raw := range strings.Split(conf, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if err := addInstalledAWGSection(result, section, fields); err != nil {
				return nil, err
			}
			section = strings.ToLower(line)
			if section != "[interface]" && section != "[peer]" {
				return nil, errors.New("unknown saved AWG section")
			}
			fields = make(map[string]string)
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if !ok || section == "" {
			return nil, errors.New("malformed saved AWG configuration")
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, errors.New("duplicate saved AWG directive")
		}
		fields[key] = strings.TrimSpace(val)
	}
	if err := addInstalledAWGSection(result, section, fields); err != nil {
		return nil, err
	}
	if result["[interface]"] == nil {
		return nil, errors.New("missing saved AWG interface")
	}
	return result, nil
}

func addInstalledAWGSection(result map[string]map[string]string, section string, fields map[string]string) error {
	if section == "" {
		return nil
	}
	id := "[interface]"
	keep := "privatekey listenport jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4 headerprotectionkey randomtrailers disablecookies"
	keyField := "privatekey"
	if section == "[peer]" {
		keyField = "publickey"
		id = fields[keyField]
		keep = "publickey presharedkey allowedips"
		if fields["allowedips"] == "" {
			return errors.New("missing saved AWG peer addresses")
		}
	}
	if !validInstalledAWGKey(fields[keyField]) {
		return errors.New("invalid saved AWG key")
	}
	if psk := fields["presharedkey"]; psk != "" && !validInstalledAWGKey(psk) {
		return errors.New("invalid saved AWG peer PSK")
	}
	if result[id] != nil {
		return errors.New("duplicate saved AWG section")
	}
	stable := make(map[string]string)
	for _, key := range strings.Fields(keep) {
		if val, ok := fields[key]; ok {
			stable[key] = val
		}
	}
	if section == "[interface]" {
		// Scalar clamping by the live implementation can change the private
		// key's encoding without changing its public identity.
		pub, err := derivePublicKeyFromPrivate(stable["privatekey"])
		if err != nil {
			return errors.New("invalid saved AWG identity")
		}
		stable["privatekey"] = pub
	}
	result[id] = stable
	return nil
}

func validInstalledAWGKey(key string) bool {
	decoded, err := base64.StdEncoding.Strict().DecodeString(key)
	return err == nil && len(decoded) == 32
}
