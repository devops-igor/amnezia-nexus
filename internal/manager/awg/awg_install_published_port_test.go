package awg

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// awgMoveListenPort rewrites the saved and running listen port of a converged
// host, as an operator changing ListenPort through the configuration-save path
// would. The container's published mapping is deliberately left alone: only the
// test decides where Docker forwards from.
func awgMoveListenPort(t *testing.T, h *rework4Host, from, to string) string {
	t.Helper()
	updated := strings.ReplaceAll(h.config, "ListenPort = "+from, "ListenPort = "+to)
	if updated == h.config {
		t.Fatalf("fixture: listen port %s not found in the saved configuration", from)
	}
	h.config, h.runtime = updated, updated
	return updated
}

// Saved configuration and the running interface can agree on a new listen port
// while Docker still publishes the port the container was created with. The
// installation is then not reachable where its clients are told to connect, so
// the repeat must not report convergence and must not promote the new port into
// the panel's metadata.
func TestAWGConvergedInstallRepeatRejectsUnpublishedListenPort(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h, mgr, server, _ := newConvergedAWGHost(t, params)
	updated := awgMoveListenPort(t, h, "51820", "51821")
	metadata := awgSnapshotAWGMetadata(t, server)
	before := len(h.commands)

	err := mgr.Install(context.Background(), server, map[string]any{"port": "51821", "awg_profile": "standard"})
	if err == nil {
		t.Fatal("install reported convergence for a port the container does not publish")
	}
	if !errors.Is(err, ErrAWGInstallPortNotPublished) {
		t.Fatalf("failure is not typed as an unpublished port: %v", err)
	}
	for _, want := range []string{"51821", "Uninstall action"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "Config view") {
		t.Errorf("refusal offers the configuration-save route, which cannot change a published port: %q", err)
	}
	if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
		t.Errorf("failed convergence rewrote the stored metadata: got %v, want %v", got, metadata)
	}
	if h.config != updated {
		t.Fatal("failed convergence replaced the saved configuration")
	}
	issued := awgCommandsSince(h, before)
	awgAssertNoForbiddenCommands(t, issued)
	awgAssertCommandIssued(t, issued, "NetworkSettings.Ports")
}

// The positive control: the same request converges when the container really
// publishes the port it serves — which is the state reinstalling produces — and
// the previously stale metadata is updated to the verified port.
func TestAWGConvergedInstallRepeatAcceptsRepublishedPort(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h, mgr, server, _ := newConvergedAWGHost(t, params)
	awgMoveListenPort(t, h, "51820", "51821")
	h.published = map[string]string{"51821": "51821"}
	before := len(h.commands)

	if err := mgr.Install(context.Background(), server, map[string]any{"port": "51821", "awg_profile": "standard"}); err != nil {
		t.Fatalf("a converged installation publishing its listen port was refused: %v", err)
	}
	meta, ok := server.Protocols["awg"].(map[string]any)
	if !ok {
		t.Fatal("converged repeat lost the AWG metadata record")
	}
	if meta["port"] != "51821" {
		t.Errorf("metadata port %v does not match the verified installation's 51821", meta["port"])
	}
	awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
}

// A mapping that forwards a different host port is as unusable as a missing one:
// the host port the configuration and the clients name is not the one Docker
// listens on.
func TestAWGConvergedInstallRepeatRejectsMisdirectedPublication(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h, mgr, server, _ := newConvergedAWGHost(t, params)
	awgMoveListenPort(t, h, "51820", "51821")
	h.published = map[string]string{"51821": "51822"}
	metadata := awgSnapshotAWGMetadata(t, server)

	err := mgr.Install(context.Background(), server, map[string]any{"port": "51821", "awg_profile": "standard"})
	if !errors.Is(err, ErrAWGInstallPortNotPublished) {
		t.Fatalf("a misdirected publication was not refused as unpublished: %v", err)
	}
	if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
		t.Error("failed convergence rewrote the stored metadata")
	}
}

// An unreadable mapping is not evidence that the port is published. The repeat
// reports an unknown state and promotes nothing, but it must not claim the
// mapping is wrong either, because this code could not read it.
func TestAWGConvergedInstallRepeatFailsWhenPublicationIsUnreadable(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h, mgr, server, _ := newConvergedAWGHost(t, params)
	metadata := awgSnapshotAWGMetadata(t, server)
	h.publishedErr = true

	err := mgr.Install(context.Background(), server, params)
	if err == nil {
		t.Fatal("an unreadable publication was reported as convergence")
	}
	if errors.Is(err, ErrAWGInstallPortNotPublished) {
		t.Errorf("an unreadable mapping was reported as a wrong mapping: %v", err)
	}
	if !strings.Contains(err.Error(), "cannot read the published AWG port mapping") {
		t.Errorf("failure does not describe the unreadable observation: %v", err)
	}
	if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
		t.Error("failed convergence rewrote the stored metadata")
	}
}

// A publication can forward the right port number on a host address that does
// not cover the address the panel advertises — a Docker daemon that restricts
// the default publication address produces exactly that, even though the panel's
// own `-p port:port/udp` asks for every address. Clients are told to connect to
// the advertised address, so convergence is reported only when an effective
// binding covers it. The wildcard binding is the positive control: the same
// converged repeat still succeeds.
func TestAWGConvergedInstallRepeatChecksPublishedAddress(t *testing.T) {
	cases := []struct {
		name    string
		hostIP  string
		wantErr bool
	}{
		{name: "wildcard_binding_covers_advertised_address", hostIP: "0.0.0.0"},
		{name: "loopback_binding_does_not_cover_advertised_address", hostIP: "127.0.0.1", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := map[string]any{"port": "51820", "awg_profile": "standard"}
			h, mgr, server, installed := newConvergedAWGHost(t, params)
			h.publishedHostIP = tc.hostIP
			metadata := awgSnapshotAWGMetadata(t, server)
			before := len(h.commands)

			err := mgr.Install(context.Background(), server, params)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("a converged installation publishing its address was refused: %v", err)
				}
				if h.config != installed {
					t.Fatal("converged repeat replaced the saved configuration")
				}
				if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
					t.Errorf("converged repeat rewrote the stored metadata: got %v, want %v", got, metadata)
				}
				return
			}
			if err == nil {
				t.Fatal("a publication that does not cover the advertised address was reported as convergence")
			}
			if !errors.Is(err, ErrAWGInstallAddressNotPublished) {
				t.Fatalf("failure is not typed as an unpublished address: %v", err)
			}
			if errors.Is(err, ErrAWGInstallPortNotPublished) {
				t.Errorf("an address-only mismatch was reported as an unpublished port: %v", err)
			}
			for _, want := range []string{"51820", "does not cover the address this server advertises"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("refusal %q does not name %q", err, want)
				}
			}
			// A reinstall reproduces the identical host binding, so offering it
			// would name a route that cannot achieve the change.
			if strings.Contains(err.Error(), "install it again") {
				t.Errorf("address refusal offers a reinstall, which cannot change the host publication: %q", err)
			}
			if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
				t.Errorf("failed convergence rewrote the stored metadata: got %v, want %v", got, metadata)
			}
			if h.config != installed {
				t.Fatal("failed convergence replaced the saved configuration")
			}
			awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
			awgAssertCommandIssued(t, awgCommandsSince(h, before), "NetworkSettings.Ports")
		})
	}
}

// A server the panel advertises by hostname can resolve to either family, and
// this check does not resolve it. A publication for one family therefore cannot
// be shown to serve the endpoint: with an AAAA-only name and an IPv4-only
// publication the advertised endpoint is unusable, and the reverse has the same
// error. The repeat must refuse, promote no metadata and change nothing, while
// the dual-stack control still converges. The absent record models a prior
// install whose metadata write never landed.
func TestAWGConvergedInstallRepeatChecksPublishedFamiliesForHostname(t *testing.T) {
	cases := []struct {
		name    string
		hostIPs []string
		wantErr bool
	}{
		{name: "ipv4_only_publication_cannot_cover_a_hostname", hostIPs: []string{"0.0.0.0"}, wantErr: true},
		{name: "ipv6_only_publication_cannot_cover_a_hostname", hostIPs: []string{"::"}, wantErr: true},
		{name: "both_family_wildcards_cover_a_hostname", hostIPs: []string{"0.0.0.0", "::"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := map[string]any{"port": "51820", "awg_profile": "standard"}
			h, mgr, server, installed := newConvergedAWGHost(t, params)
			server.Host = "vpn.example.com"
			h.publishedHostIPs = tc.hostIPs
			delete(server.Protocols, "awg") // the prior install's metadata write never landed
			before := len(h.commands)

			err := mgr.Install(context.Background(), server, params)
			awgAssertCommandIssued(t, awgCommandsSince(h, before), "NetworkSettings.Ports")
			awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("a publication serving both families was refused: %v", err)
				}
				meta, ok := server.Protocols["awg"].(map[string]any)
				if !ok {
					t.Fatal("verified convergence did not promote the AWG metadata")
				}
				if meta["port"] != "51820" {
					t.Errorf("promoted metadata port %v does not match the verified installation's 51820", meta["port"])
				}
				if h.config != installed {
					t.Fatal("converged repeat replaced the saved configuration")
				}
				return
			}
			if err == nil {
				t.Fatal("a single-family publication was accepted for a hostname whose addresses are not resolved")
			}
			if !errors.Is(err, ErrAWGInstallAddressUnverified) {
				t.Fatalf("failure is not typed as unverified coverage: %v", err)
			}
			if errors.Is(err, ErrAWGInstallAddressNotPublished) || errors.Is(err, ErrAWGInstallPortNotPublished) {
				t.Errorf("unverified coverage was reported as a known publication defect: %v", err)
			}
			for _, want := range []string{"51820", "both IPv4 and IPv6"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("refusal %q does not name %q", err, want)
				}
			}
			if strings.Contains(err.Error(), "install it again") {
				t.Errorf("unverified coverage offers a reinstall, which cannot change the host publication: %q", err)
			}
			if _, promoted := server.Protocols["awg"]; promoted {
				t.Error("refused convergence promoted the AWG metadata")
			}
			if h.config != installed {
				t.Fatal("failed convergence replaced the saved configuration")
			}
		})
	}
}

// awgPublicationAddressStatus is the one decision that decides whether a Docker
// publication reaches the address clients are told to use. Its inputs are the
// container's agreed bindings and the address the panel stores for the server,
// and it must refuse what it cannot establish rather than assume. A hostname is
// the case that used to be inferred from a missing literal parse: one address
// family published says nothing about the family the name resolves to, so only
// a publication serving both families is coverage.
func TestAWGPublicationAddressStatus(t *testing.T) {
	cases := []struct {
		name       string
		bindings   []awgContainerPortBinding
		advertised string
		want       awgPublicationStatus
	}{
		{name: "empty_binding_is_every_address", bindings: []awgContainerPortBinding{{HostIP: ""}}, advertised: "198.51.100.81", want: awgPublicationPublished},
		{name: "empty_binding_covers_a_hostname", bindings: []awgContainerPortBinding{{HostIP: ""}}, advertised: "vpn.example.com", want: awgPublicationPublished},
		{name: "ipv4_wildcard_covers_ipv4", bindings: []awgContainerPortBinding{{HostIP: "0.0.0.0"}}, advertised: "198.51.100.81", want: awgPublicationPublished},
		{name: "ipv4_wildcard_does_not_cover_ipv6", bindings: []awgContainerPortBinding{{HostIP: "0.0.0.0"}}, advertised: "2001:db8::1", want: awgPublicationWrongAddress},
		{name: "ipv6_wildcard_covers_ipv6", bindings: []awgContainerPortBinding{{HostIP: "::"}}, advertised: "2001:db8::1", want: awgPublicationPublished},
		{name: "ipv4_only_publication_does_not_establish_hostname_coverage", bindings: []awgContainerPortBinding{{HostIP: "0.0.0.0"}}, advertised: "aaaa-only.vpn.example.com", want: awgPublicationAddressUnverified},
		{name: "ipv6_only_publication_does_not_establish_hostname_coverage", bindings: []awgContainerPortBinding{{HostIP: "::"}}, advertised: "a-only.vpn.example.com", want: awgPublicationAddressUnverified},
		{name: "both_family_wildcards_establish_hostname_coverage", bindings: []awgContainerPortBinding{{HostIP: "0.0.0.0"}, {HostIP: "::"}}, advertised: "vpn.example.com", want: awgPublicationPublished},
		{name: "same_address", bindings: []awgContainerPortBinding{{HostIP: "198.51.100.81"}}, advertised: "198.51.100.81", want: awgPublicationPublished},
		{name: "bracketed_advertised_ipv6", bindings: []awgContainerPortBinding{{HostIP: "2001:db8::1"}}, advertised: "[2001:db8::1]", want: awgPublicationPublished},
		{name: "loopback_does_not_cover_public_address", bindings: []awgContainerPortBinding{{HostIP: "127.0.0.1"}}, advertised: "198.51.100.81", want: awgPublicationWrongAddress},
		{name: "loopback_covers_a_loopback_advertisement", bindings: []awgContainerPortBinding{{HostIP: "127.0.0.1"}}, advertised: "127.0.0.1", want: awgPublicationPublished},
		{name: "concrete_binding_cannot_establish_hostname_coverage", bindings: []awgContainerPortBinding{{HostIP: "198.51.100.81"}}, advertised: "vpn.example.com", want: awgPublicationAddressUnverified},
		{name: "unparseable_binding_is_not_coverage", bindings: []awgContainerPortBinding{{HostIP: "all-interfaces"}}, advertised: "198.51.100.81", want: awgPublicationWrongAddress},
		{name: "unparseable_binding_does_not_establish_hostname_coverage", bindings: []awgContainerPortBinding{{HostIP: "all-interfaces"}}, advertised: "vpn.example.com", want: awgPublicationAddressUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := awgPublicationAddressStatus(tc.bindings, tc.advertised); got != tc.want {
				t.Errorf("awgPublicationAddressStatus(%v, %q) = %v, want %v", tc.bindings, tc.advertised, got, tc.want)
			}
		})
	}
}

// The classification keeps the existing port-number checks and decides address
// coverage over all agreeing bindings: a mapping is usable only when its host
// port agrees and its bindings serve the advertised endpoint. Dual-stack
// publications carry an entry per address family, so the two wildcards together
// cover a hostname while either one alone does not.
func TestAWGCheckUDPPublicationClassifiesMapping(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		advertised string
		want       awgPublicationStatus
	}{
		{name: "wildcard_same_port", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51820"}]}`, advertised: "198.51.100.81", want: awgPublicationPublished},
		{name: "empty_binding_same_port", raw: `{"51820/udp":[{"HostIp":"","HostPort":"51820"}]}`, advertised: "198.51.100.81", want: awgPublicationPublished},
		{name: "dual_stack_wildcard_same_port", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51820"},{"HostIp":"::","HostPort":"51820"}]}`, advertised: "198.51.100.81", want: awgPublicationPublished},
		{name: "matching_specific_address", raw: `{"51820/udp":[{"HostIp":"198.51.100.81","HostPort":"51820"}]}`, advertised: "198.51.100.81", want: awgPublicationPublished},
		{name: "loopback_same_port", raw: `{"51820/udp":[{"HostIp":"127.0.0.1","HostPort":"51820"}]}`, advertised: "198.51.100.81", want: awgPublicationWrongAddress},
		{name: "single_family_publication_leaves_hostname_coverage_unverified", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51820"}]}`, advertised: "aaaa-only.vpn.example.com", want: awgPublicationAddressUnverified},
		{name: "dual_stack_publication_covers_hostname", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51820"},{"HostIp":"::","HostPort":"51820"}]}`, advertised: "vpn.example.com", want: awgPublicationPublished},
		{name: "missing_mapping", raw: `{"51821/udp":[{"HostIp":"0.0.0.0","HostPort":"51821"}]}`, advertised: "198.51.100.81", want: awgPublicationMissing},
		{name: "wrong_host_port", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51822"}]}`, advertised: "198.51.100.81", want: awgPublicationWrongPort},
		{name: "one_entry_forwards_another_port", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51820"},{"HostIp":"127.0.0.1","HostPort":"51821"}]}`, advertised: "198.51.100.81", want: awgPublicationWrongPort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := awgCheckUDPPublication(tc.raw, "51820", tc.advertised)
			if err != nil {
				t.Fatalf("awgCheckUDPPublication: %v", err)
			}
			if got != tc.want {
				t.Errorf("awgCheckUDPPublication(%q, advertised %q) = %v, want %v", tc.raw, tc.advertised, got, tc.want)
			}
		})
	}
	if _, err := awgCheckUDPPublication("not-json", "51820", "198.51.100.81"); err == nil {
		t.Error("an unparseable mapping was classified instead of reported as unreadable")
	}
}
