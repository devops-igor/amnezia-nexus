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

// awgPublishedHostCovers is the one decision that decides whether a Docker
// publication reaches the address clients are told to use. Its inputs are the
// binding address Docker reports and the address the panel stores for the
// server, and it must refuse what it cannot establish rather than assume.
func TestAWGPublishedHostCoversAdvertisedAddress(t *testing.T) {
	cases := []struct {
		name       string
		hostIP     string
		advertised string
		want       bool
	}{
		{name: "empty_binding_is_every_address", hostIP: "", advertised: "198.51.100.81", want: true},
		{name: "ipv4_wildcard_covers_ipv4", hostIP: "0.0.0.0", advertised: "198.51.100.81", want: true},
		{name: "ipv4_wildcard_covers_hostname", hostIP: "0.0.0.0", advertised: "vpn.example.com", want: true},
		{name: "ipv6_wildcard_covers_ipv6", hostIP: "::", advertised: "2001:db8::1", want: true},
		{name: "ipv6_wildcard_covers_hostname", hostIP: "::", advertised: "vpn.example.com", want: true},
		{name: "ipv6_wildcard_does_not_establish_ipv4_coverage", hostIP: "::", advertised: "198.51.100.81", want: false},
		{name: "same_address", hostIP: "198.51.100.81", advertised: "198.51.100.81", want: true},
		{name: "bracketed_advertised_ipv6", hostIP: "2001:db8::1", advertised: "[2001:db8::1]", want: true},
		{name: "loopback_does_not_cover_public_address", hostIP: "127.0.0.1", advertised: "198.51.100.81", want: false},
		{name: "loopback_covers_a_loopback_advertisement", hostIP: "127.0.0.1", advertised: "127.0.0.1", want: true},
		{name: "specific_binding_cannot_establish_hostname_coverage", hostIP: "198.51.100.81", advertised: "vpn.example.com", want: false},
		{name: "unparseable_binding_is_not_coverage", hostIP: "all-interfaces", advertised: "198.51.100.81", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := awgPublishedHostCovers(tc.hostIP, tc.advertised); got != tc.want {
				t.Errorf("awgPublishedHostCovers(%q, %q) = %v, want %v", tc.hostIP, tc.advertised, got, tc.want)
			}
		})
	}
}

// The classification keeps the existing port-number checks and adds address
// coverage: a mapping is usable only when its host port agrees and one of its
// bindings covers the advertised address. Dual-stack publications carry an
// entry per address family, so a wildcard entry for the advertised family is
// coverage even when the other family's entry is present.
func TestAWGCheckUDPPublicationClassifiesMapping(t *testing.T) {
	const advertised = "198.51.100.81"
	cases := []struct {
		name string
		raw  string
		want awgPublicationStatus
	}{
		{name: "wildcard_same_port", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51820"}]}`, want: awgPublicationPublished},
		{name: "empty_binding_same_port", raw: `{"51820/udp":[{"HostIp":"","HostPort":"51820"}]}`, want: awgPublicationPublished},
		{name: "dual_stack_wildcard_same_port", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51820"},{"HostIp":"::","HostPort":"51820"}]}`, want: awgPublicationPublished},
		{name: "matching_specific_address", raw: `{"51820/udp":[{"HostIp":"198.51.100.81","HostPort":"51820"}]}`, want: awgPublicationPublished},
		{name: "loopback_same_port", raw: `{"51820/udp":[{"HostIp":"127.0.0.1","HostPort":"51820"}]}`, want: awgPublicationWrongAddress},
		{name: "missing_mapping", raw: `{"51821/udp":[{"HostIp":"0.0.0.0","HostPort":"51821"}]}`, want: awgPublicationMissing},
		{name: "wrong_host_port", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51822"}]}`, want: awgPublicationWrongPort},
		{name: "one_entry_forwards_another_port", raw: `{"51820/udp":[{"HostIp":"0.0.0.0","HostPort":"51820"},{"HostIp":"127.0.0.1","HostPort":"51821"}]}`, want: awgPublicationWrongPort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := awgCheckUDPPublication(tc.raw, "51820", advertised)
			if err != nil {
				t.Fatalf("awgCheckUDPPublication: %v", err)
			}
			if got != tc.want {
				t.Errorf("awgCheckUDPPublication(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
	if _, err := awgCheckUDPPublication("not-json", "51820", advertised); err == nil {
		t.Error("an unparseable mapping was classified instead of reported as unreadable")
	}
}
