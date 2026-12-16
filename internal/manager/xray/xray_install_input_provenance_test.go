package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// incumbentLaunchInspectReply answers the launch-input probe from the mock
// container state and a fixture's independently modeled launch descriptor. The
// caller holds m.mu.
func (m *mockXraySSHClient) incumbentLaunchInspectReply() (string, string, int, error) {
	present := false
	switch {
	case m.backupContainerAlive:
		present = false
	case m.existingContainer != nil:
		present = *m.existingContainer
	case m.checkedInitialCfg && !m.hadInitialConfig:
		present = false
	default:
		present = m.dockerAlive
	}
	if !present {
		return "", "Error: No such container: amnezia-xray", 1, nil
	}
	entrypoint := m.launchEntrypoint
	if entrypoint == nil {
		entrypoint = []string{"/usr/bin/xray"}
	}
	cmd := m.launchCmd
	if cmd == nil {
		cmd = []string{"-config", "/etc/xray/config.json"}
	}
	image := m.launchImage
	if image == "" && !m.launchImageSet {
		image = XrayLegacyImage
	}
	mounts := m.launchMounts
	if mounts == nil {
		mounts = []incumbentMount{
			{Type: "tmpfs", Destination: "/tmp"},
			{Type: "tmpfs", Destination: "/run"},
			{Type: "bind", Source: XrayConfigDir, Destination: "/etc/xray"},
			{Type: "bind", Source: XrayConfigDir, Destination: "/usr/local/etc/xray"},
			{Type: "bind", Source: "/var/lib/docker/containers/fixture/resolv.conf", Destination: "/etc/resolv.conf"},
		}
	}
	cfgJSON, err := json.Marshal(incumbentLaunchConfig{
		Image:      image,
		Entrypoint: entrypoint,
		Cmd:        cmd,
		Env:        m.launchEnv,
	})
	if err != nil {
		return "", "", -1, err
	}
	mountJSON, err := json.Marshal(mounts)
	if err != nil {
		return "", "", -1, err
	}
	return string(cfgJSON) + "\n" + string(mountJSON) + "\n", "", 0, nil
}

// listedButUnresolvedConfigSSH models an SFTP Stat that follows a link with no
// target (or a sudo fallback that sees no regular file) while the privileged
// directory listing still names config.json.
type listedButUnresolvedConfigSSH struct {
	*mockXraySSHClient
	statErr error
}

func (m *listedButUnresolvedConfigSSH) FileExists(ctx context.Context, remotePath string) (bool, error) {
	if remotePath == XrayConfigPath {
		if m.statErr != nil {
			return false, m.statErr
		}
		return false, nil
	}
	return m.mockXraySSHClient.FileExists(ctx, remotePath)
}

func TestXrayInstall_IncumbentLaunchProvenance(t *testing.T) {
	const oldSNI = "managed-inputs.example.net"
	const newSNI = "retarget-inputs.example.net"

	seedKey, _, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	seed, err := RenderXrayConfig(8443, managedCompanionPort, oldSNI, oldSNI+":443", seedKey,
		[]string{"0123456789abcdef"}, []XrayClient{{ID: "11111111-2222-4333-8444-555555555555", Flow: "xtls-rprx-vision", Email: "alice"}})
	if err != nil {
		t.Fatalf("RenderXrayConfig: %v", err)
	}
	params := map[string]any{
		"port": 8444,
		"vless_options": &models.VLESSInstallOptions{
			Port:         "8444",
			ServerName:   newSNI,
			Flow:         "xtls-rprx-vision",
			ScanEvidence: compatibleTargetEvidence(newSNI, []string{"192.0.2.9", "2001:db8::20"}),
		},
	}

	legacyFileBinds := []incumbentMount{
		{Type: "tmpfs", Destination: "/tmp"},
		{Type: "tmpfs", Destination: "/run"},
		{Type: "bind", Source: XrayConfigPath, Destination: "/etc/xray/config.json"},
		{Type: "bind", Source: XrayConfigPath, Destination: "/usr/local/etc/xray/config.json"},
		{Type: "bind", Source: XrayConfigDir + "/resolv.conf", Destination: "/etc/resolv.conf"},
	}
	defaultMounts := []incumbentMount{
		{Type: "tmpfs", Destination: "/tmp"},
		{Type: "tmpfs", Destination: "/run"},
		{Type: "bind", Source: XrayConfigDir, Destination: "/etc/xray"},
		{Type: "bind", Source: XrayConfigDir, Destination: "/usr/local/etc/xray"},
		{Type: "bind", Source: "/var/lib/docker/containers/fixture/resolv.conf", Destination: "/etc/resolv.conf"},
	}
	extraConfigMount := append(append([]incumbentMount(nil), defaultMounts...),
		incumbentMount{Type: "bind", Source: "/srv/operator-xray/custom.json", Destination: "/etc/xray/overrides.json"})

	const unknownImage = "ghcr.io/site-maintained/xray-core:1.8.24@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const mutableTagImage = "ghcr.io/xtls/xray-core:1.8.24"
	const digestOnlyLegacyImage = "ghcr.io/xtls/xray-core@" + XrayLegacyDigest

	cases := []struct {
		name            string
		image           string
		unobservableImg bool
		entrypoint      []string
		cmd             []string
		env             []string
		mounts          []incumbentMount
		wantAccept      bool
		wantErrParts    []string
		wantImage       string
	}{
		{
			name:       "recognized current managed dir mounts with explicit config positive",
			entrypoint: []string{"/usr/local/bin/xray"},
			cmd:        []string{"-config", "/etc/xray/config.json"},
			mounts:     defaultMounts,
			wantAccept: true,
			wantImage:  XrayLegacyImage,
		},
		{
			name:       "recognized modern confdir managed launch positive",
			image:      XrayModernPQImage,
			entrypoint: []string{"/usr/local/bin/xray"},
			cmd:        []string{"-confdir", "/usr/local/etc/xray/"},
			mounts:     defaultMounts,
			wantAccept: true,
			wantImage:  XrayLegacyImage,
		},
		{
			name:       "recognized legacy file bind managed launch positive",
			entrypoint: []string{"/usr/bin/xray"},
			cmd:        []string{"-config", "/etc/xray/config.json"},
			mounts:     legacyFileBinds,
			wantAccept: true,
			wantImage:  XrayLegacyImage,
		},
		{
			name:       "pinned digest reference without tag is recognized as immutable identity",
			image:      digestOnlyLegacyImage,
			entrypoint: []string{"/usr/local/bin/xray"},
			cmd:        []string{"-config", "/etc/xray/config.json"},
			mounts:     defaultMounts,
			wantAccept: true,
			wantImage:  XrayLegacyImage,
		},
		{
			name:         "unknown incumbent image with recognized launch descriptor is refused",
			image:        unknownImage,
			entrypoint:   []string{"/usr/local/bin/xray"},
			cmd:          []string{"-config", "/etc/xray/config.json"},
			mounts:       defaultMounts,
			wantErrParts: []string{unknownImage, "unknown provenance", "pinned managed engine image"},
		},
		{
			name:         "mutable engine tag without digest is refused",
			image:        mutableTagImage,
			entrypoint:   []string{"/usr/local/bin/xray"},
			cmd:          []string{"-config", "/etc/xray/config.json"},
			mounts:       defaultMounts,
			wantErrParts: []string{mutableTagImage, "unknown provenance"},
		},
		{
			name:            "unobservable incumbent image is refused",
			unobservableImg: true,
			entrypoint:      []string{"/usr/local/bin/xray"},
			cmd:             []string{"-config", "/etc/xray/config.json"},
			mounts:          defaultMounts,
			wantErrParts:    []string{"unobservable", "unknown provenance"},
		},
		{
			name:         "extra mounted config input is refused",
			entrypoint:   []string{"/usr/local/bin/xray"},
			cmd:          []string{"-config", "/etc/xray/config.json"},
			mounts:       extraConfigMount,
			wantErrParts: []string{"/etc/xray/overrides.json", "/srv/operator-xray/custom.json", "Keep the existing service"},
		},
		{
			name:       "alternate config directory mount is refused",
			entrypoint: []string{"/usr/local/bin/xray"},
			cmd:        []string{"-config", "/etc/xray/config.json"},
			mounts: []incumbentMount{
				{Type: "bind", Source: "/srv/operator-xray", Destination: "/etc/xray"},
			},
			wantErrParts: []string{"/srv/operator-xray", "/etc/xray"},
		},
		{
			name:         "config selecting environment is refused",
			entrypoint:   []string{"/usr/local/bin/xray"},
			cmd:          []string{"-config", "/etc/xray/config.json"},
			env:          []string{"XRAY_LOCATION_CONFDIR=/srv/operator-xray"},
			mounts:       defaultMounts,
			wantErrParts: []string{"XRAY_LOCATION_CONFDIR", "environment input"},
		},
		{
			name:         "unknown entrypoint is refused",
			entrypoint:   []string{"/bin/sh"},
			cmd:          []string{"-config", "/etc/xray/config.json"},
			mounts:       defaultMounts,
			wantErrParts: []string{"/bin/sh", "entrypoint"},
		},
		{
			name:         "alternate config arguments are refused",
			entrypoint:   []string{"/usr/local/bin/xray"},
			cmd:          []string{"-config", "/srv/operator-xray/custom.json"},
			mounts:       defaultMounts,
			wantErrParts: []string{"/srv/operator-xray/custom.json", "config arguments"},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mockSSH := newMockXraySSHClient()
			mockSSH.files[XrayConfigPath] = append([]byte(nil), seed...)
			observedImage := tc.image
			if observedImage == "" && !tc.unobservableImg {
				observedImage = XrayLegacyImage
			}
			mockSSH.launchImage = observedImage
			mockSSH.launchImageSet = true
			mockSSH.launchEntrypoint = tc.entrypoint
			mockSSH.launchCmd = tc.cmd
			mockSSH.launchEnv = tc.env
			if tc.mounts != nil {
				mockSSH.launchMounts = tc.mounts
			}

			proofs := 0
			mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
			mgr.SetTargetRevalidator(func(context.Context, ssh.SSHClient, string, RealityEndpointScope, *models.VLESSTargetScanEvidence) error {
				proofs++
				return nil
			})
			mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
				return 15, nil
			})
			server := &models.Server{
				ID:   int64(4100 + i),
				Host: "198.51.100.9",
				Protocols: map[string]any{
					models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": oldSNI, "flow": "xtls-rprx-vision"},
				},
			}
			beforeMeta, _ := json.Marshal(server.Protocols)
			beforeAlive := mockSSH.dockerAlive

			err := mgr.Install(context.Background(), server, params)

			if !tc.wantAccept {
				if !errors.Is(err, ErrTargetRevalidation) {
					t.Fatalf("error = %v, want ErrTargetRevalidation refusal", err)
				}
				for _, want := range append([]string{
					"unsupported retained Xray configuration",
					"Nothing was changed",
					"Keep the existing service",
					"recreate the target as a managed",
				}, tc.wantErrParts...) {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("error = %q, want it to name %q", err.Error(), want)
					}
				}
				if n := mockSSH.uploadCount(); n != 0 {
					t.Fatalf("uploads = %d, want zero uploads for an unsupported incumbent launch", n)
				}
				if !bytes.Equal(mockSSH.files[XrayConfigPath], seed) {
					t.Fatal("refusal changed the retained config bytes")
				}
				if mockSSH.dockerAlive != beforeAlive || !beforeAlive {
					t.Fatalf("container state changed: dockerAlive %v -> %v", beforeAlive, mockSSH.dockerAlive)
				}
				afterMeta, _ := json.Marshal(server.Protocols)
				if !bytes.Equal(afterMeta, beforeMeta) {
					t.Fatalf("refusal changed server metadata: %s", afterMeta)
				}
				if proofs != 0 {
					t.Fatalf("target proofs = %d, want refusal before target proof", proofs)
				}
				for _, cmd := range mockSSH.commands {
					for _, forbidden := range []string{"docker run", "docker stop", "docker rename", "docker rm", "docker pull", "mkdir -p"} {
						if strings.Contains(cmd, forbidden) {
							t.Fatalf("refusal mutated the host: found %q in %q", forbidden, cmd)
						}
					}
				}
				return
			}

			if err != nil {
				t.Fatalf("Install: %v", err)
			}
			if proofs != 1 {
				t.Fatalf("target proofs = %d, want one proof after admitted launch inputs", proofs)
			}
			if n := mockSSH.uploadCount(); n != 1 {
				t.Fatalf("uploads = %d, want the single admitted replacement upload", n)
			}
			uploaded := mockSSH.files[XrayConfigPath]
			manifest, err := parseManagedTemplate(uploaded)
			if err != nil {
				t.Fatalf("uploaded bytes are not the managed template: %v", err)
			}
			if len(manifest.Inbounds) != 2 || manifest.Inbounds[0].Port != 8444 {
				t.Fatalf("uploaded listeners = %d port %d, want managed retarget pair", len(manifest.Inbounds), manifest.Inbounds[0].Port)
			}
			if got := manifest.Inbounds[0].StreamSettings.RealitySettings.ServerNames; len(got) != 1 || got[0] != newSNI {
				t.Fatalf("uploaded serverNames = %v, want [%s]", got, newSNI)
			}
			var ranImage string
			for _, cmd := range mockSSH.commands {
				if strings.Contains(cmd, "docker run") {
					ranImage = cmd
				}
			}
			if !strings.Contains(ranImage, tc.wantImage) || !strings.Contains(ranImage, "-config ") {
				t.Fatalf("docker run did not launch the pinned image with the explicit managed file:\n%s", ranImage)
			}
			protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
			if protoMeta["server_name"] != newSNI || protoMeta["port"] != 8444 {
				t.Fatalf("durable metadata = %v, want retargeted hostname and port", protoMeta)
			}
		})
	}
}

func TestXrayInstall_RefusesListedUnresolvedConfigPath(t *testing.T) {
	const target = "fresh-path.example.net"

	newParams := func() map[string]any {
		return map[string]any{
			"port": 443,
			"vless_options": &models.VLESSInstallOptions{
				Port:         "443",
				ServerName:   target,
				Flow:         "xtls-rprx-vision",
				ScanEvidence: compatibleTargetEvidence(target, []string{"192.0.2.9"}),
			},
		}
	}

	t.Run("config.json listed with no stat target is refused before proof or upload", func(t *testing.T) {
		seedKey, _, err := GenerateRealityKeypair()
		if err != nil {
			t.Fatalf("GenerateRealityKeypair: %v", err)
		}
		seed, err := RenderXrayConfig(8443, managedCompanionPort, "old.example.net", "old.example.net:443", seedKey,
			[]string{"0123456789abcdef"}, []XrayClient{{ID: "11111111-2222-4333-8444-555555555555", Flow: "xtls-rprx-vision"}})
		if err != nil {
			t.Fatalf("RenderXrayConfig: %v", err)
		}
		base := newMockXraySSHClient()
		base.files[XrayConfigPath] = append([]byte(nil), seed...)
		// The directory entry is visible but no usable file resolves; the
		// canonical container has not been recreated yet.
		base.checkedInitialCfg = true
		base.hadInitialConfig = false
		base.dockerAlive = false
		mockSSH := &listedButUnresolvedConfigSSH{mockXraySSHClient: base}

		proofs := 0
		mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
		mgr.SetTargetRevalidator(func(context.Context, ssh.SSHClient, string, RealityEndpointScope, *models.VLESSTargetScanEvidence) error {
			proofs++
			return nil
		})
		server := &models.Server{
			ID:   int64(4200),
			Host: "198.51.100.10",
			Protocols: map[string]any{
				models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "server_name": "old.example.net", "flow": "xtls-rprx-vision"},
			},
		}
		beforeMeta, _ := json.Marshal(server.Protocols)

		err = mgr.Install(context.Background(), server, newParams())
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation refusal", err)
		}
		for _, want := range []string{XrayConfigPath, "listed in", "no usable file", "Nothing was changed", "Keep the existing service"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if n := base.uploadCount(); n != 0 {
			t.Fatalf("uploads = %d, want zero uploads", n)
		}
		if !bytes.Equal(base.files[XrayConfigPath], seed) {
			t.Fatal("refusal changed the visible retained config bytes")
		}
		if base.dockerAlive {
			t.Fatal("refusal started or created a container")
		}
		afterMeta, _ := json.Marshal(server.Protocols)
		if !bytes.Equal(afterMeta, beforeMeta) {
			t.Fatalf("refusal changed server metadata: %s", afterMeta)
		}
		if proofs != 0 {
			t.Fatalf("target proofs = %d, want refusal before proof", proofs)
		}
		for _, cmd := range base.commands {
			for _, forbidden := range []string{"docker run", "docker stop", "docker rename", "docker rm", "docker pull", "mkdir -p"} {
				if strings.Contains(cmd, forbidden) {
					t.Fatalf("refusal mutated the host: found %q in %q", forbidden, cmd)
				}
			}
		}
	})

	t.Run("config file observed without its directory entry is refused", func(t *testing.T) {
		base := newMockXraySSHClient()
		base.files[XrayConfigPath] = []byte(`{"inbounds":[]}`)
		mockSSH := &contradictoryUnlistedConfigSSH{mockXraySSHClient: base}

		mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
		server := &models.Server{ID: int64(4201), Host: "198.51.100.11"}
		err := mgr.Install(context.Background(), server, newParams())
		if !errors.Is(err, ErrTargetRevalidation) || !strings.Contains(err.Error(), XrayConfigPath) || !strings.Contains(err.Error(), "not listed in") {
			t.Fatalf("error = %v, want refusal naming %s as not listed", err, XrayConfigPath)
		}
		if n := base.uploadCount(); n != 0 {
			t.Fatalf("uploads = %d, want zero uploads", n)
		}
	})

	t.Run("genuine directory absence is admitted as fresh", func(t *testing.T) {
		base := newMockXraySSHClient()
		base.checkedInitialCfg = true
		base.hadInitialConfig = false
		base.dockerAlive = false

		proofs := 0
		mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: base}, awg.NewServerLockRegistry())
		mgr.SetTargetRevalidator(func(context.Context, ssh.SSHClient, string, RealityEndpointScope, *models.VLESSTargetScanEvidence) error {
			proofs++
			return nil
		})
		mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
			return 15, nil
		})
		server := &models.Server{ID: int64(4202), Host: "198.51.100.12"}
		if err := mgr.Install(context.Background(), server, newParams()); err != nil {
			t.Fatalf("Install: %v", err)
		}
		if proofs != 1 {
			t.Fatalf("target proofs = %d, want one proof for a genuine fresh install", proofs)
		}
		if n := base.uploadCount(); n != 1 {
			t.Fatalf("uploads = %d, want one fresh managed upload", n)
		}
		uploaded := base.files[XrayConfigPath]
		manifest, err := parseManagedTemplate(uploaded)
		if err != nil {
			t.Fatalf("uploaded bytes are not the managed template: %v", err)
		}
		if len(manifest.Inbounds) != 2 || manifest.Inbounds[0].Port != 443 {
			t.Fatalf("fresh upload listeners = %d port %d, want managed pair on 443", len(manifest.Inbounds), manifest.Inbounds[0].Port)
		}
		protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
		if protoMeta["installed"] != true || protoMeta["server_name"] != target || protoMeta["port"] != 443 {
			t.Fatalf("fresh durable metadata = %v, want installed target on 443", protoMeta)
		}
	})
}

// contradictoryUnlistedConfigSSH models a config file observable by stat while
// the config directory listing omits it.
type contradictoryUnlistedConfigSSH struct {
	*mockXraySSHClient
}

func (m *contradictoryUnlistedConfigSSH) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.HasPrefix(cmd, "if [ -d '") && strings.Contains(cmd, "ls -A") {
		return "", "", 0, nil
	}
	return m.mockXraySSHClient.RunSudoCommand(ctx, cmd)
}
