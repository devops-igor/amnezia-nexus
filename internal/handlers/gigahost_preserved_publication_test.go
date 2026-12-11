package handlers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// awgDeployRetryHostMock models a host that gains one running AWG container
// during the first provisioning attempt and keeps it, publishing its UDP port on
// publishedIP. The container's saved configuration is the one the install
// uploaded, so a later attempt meets the installation the first attempt left.
func awgDeployRetryHostMock(publishedIP string) *testMockSSHClient {
	running := false
	mock := &testMockSSHClient{}
	mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "docker run -d"):
			running = true
			return "", "", 0, nil
		case strings.Contains(cmd, "docker ps -a --filter name=amnezia-awg"):
			if running {
				return "amnezia-awg\n", "", 0, nil
			}
			return "", "", 0, nil
		case strings.Contains(cmd, "docker inspect -f '{{.State.Status}}'"):
			if !running {
				return "", "no such container", 1, nil
			}
			return "running\n", "", 0, nil
		case strings.Contains(cmd, "NetworkSettings.Ports"):
			return `{"55424/udp":[{"HostIp":"` + publishedIP + `","HostPort":"55424"}]}`, "", 0, nil
		case strings.Contains(cmd, "docker --version"):
			return "Docker version 24.0.5, build cedb786", "", 0, nil
		case strings.Contains(cmd, "ss -lun") || strings.Contains(cmd, "docker ps --filter publish"):
			// Nothing else on the host binds or publishes the requested UDP port.
			return "", "", 0, nil
		}
		if out, stderr, code, err, ok := mock.handleAWGProvisioning(cmd); ok {
			return out, stderr, code, err
		}
		return "ok", "", 0, nil
	}
	return mock
}

// The hosting caller records a protocol as installed as soon as the protocol
// manager returns success, and its later backend qualification runs after that
// write. A preserved retry therefore cannot be allowed to adopt the container a
// refused attempt left behind on its saved and running configuration alone: the
// same unchanged publication that was refused once would be durably recorded as
// installed on the retry.
//
// This drives the real caller and the real manager across both attempts over one
// unchanged host, and checks the durable row after each attempt.
func TestHostingPreservedRetryDoesNotRecordRefusedPublication(t *testing.T) {
	cases := []struct {
		name        string
		publishedIP string
		wantRefusal bool
	}{
		{"wrong_binding", "127.0.0.1", true},
		{"covering_binding", "0.0.0.0", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, db, _ := setupTestHandlersWithMockSSH(t, awgDeployRetryHostMock(tc.publishedIP))
			ctx := context.Background()

			id, err := db.CreateServer(ctx, &models.Server{
				Name:      "Preserved-Retry-Server",
				Host:      "198.51.100.91",
				SSHUser:   "root",
				Protocols: map[string]any{"other": "retained"},
			})
			if err != nil {
				t.Fatalf("create the server: %v", err)
			}
			req := GigahostDeployRequest{
				OrderID:  "ord_preserved_retry",
				Protocol: models.ProtocolAWG,
				Port:     "55424",
			}

			for attempt := 1; attempt <= 2; attempt++ {
				server, err := db.GetServer(ctx, id)
				if err != nil || server == nil {
					t.Fatalf("attempt %d: load the server: %v", attempt, err)
				}
				auditPort, installErr := h.installDeployProtocol(ctx, server, req)

				reloaded, err := db.GetServer(ctx, id)
				if err != nil || reloaded == nil {
					t.Fatalf("attempt %d: reload the server: %v", attempt, err)
				}
				meta, recorded := reloaded.Protocols["awg"].(map[string]any)
				if tc.wantRefusal {
					if !errors.Is(installErr, awg.ErrAWGInstallAddressNotPublished) {
						t.Errorf("attempt %d: error = %v, want the typed endpoint refusal", attempt, installErr)
					}
					if recorded && meta["installed"] == true {
						t.Errorf("attempt %d: the durable record says installed after a refused publication: %v", attempt, meta)
					}
				} else {
					if installErr != nil {
						t.Fatalf("attempt %d: covering publication failed: %v", attempt, installErr)
					}
					if !recorded || meta["installed"] != true {
						t.Fatalf("attempt %d: the covering publication was not recorded as installed: %v", attempt, reloaded.Protocols["awg"])
					}
					if auditPort != "55424" {
						t.Errorf("attempt %d: audit port = %q, want 55424", attempt, auditPort)
					}
				}
				if reloaded.Protocols["other"] != "retained" {
					t.Fatalf("attempt %d: an unrelated protocol record changed", attempt)
				}
			}
		})
	}
}
