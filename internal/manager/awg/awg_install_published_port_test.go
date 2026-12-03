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
	for _, want := range []string{"51821", "uninstall"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "server_config/save") {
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
