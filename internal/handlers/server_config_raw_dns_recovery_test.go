package handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRawConfigSaveDNSAmbiguousUpload(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		committed, restoreFails bool
	}{
		{"before-write", false, false}, {"lost-ack", true, false}, {"recovery-failed", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newRawConfigHost()
			path := dnsConfigPath(t)
			const old = "server:\n  verbosity: 1\n"
			const serving = "server:\n  verbosity: 0\n"
			const candidate = "server:\n  verbosity: 2\n"
			host.files[path], host.files[rawConfigTestDNSContainerKey] = []byte(old), []byte(serving)
			upload := host.client.uploadFn
			liveWrites := 0
			host.client.uploadFn = func(ctx context.Context, p string, b []byte) error {
				if p != path || string(b) != candidate {
					return upload(ctx, p, b)
				}
				liveWrites++
				if tc.committed {
					if err := upload(ctx, p, b); err != nil {
						return err
					}
				}
				return errors.New("fixture acknowledgement lost")
			}
			var recoveryDeadline bool
			host.client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				if strings.HasPrefix(cmd, "cp -p ") && strings.Contains(cmd, " && mv ") {
					deadline, ok := ctx.Deadline()
					recoveryDeadline = ok && time.Until(deadline) > 0 && time.Until(deadline) <= 30*time.Second
					if tc.restoreFails {
						return "", "fixture restore failed", 1, nil
					}
				}
				return host.run(ctx, cmd)
			}
			router, id := setupRawConfigSaveTest(t, host, "dns")
			w := performServerConfigSave(t, router, id, "dns", candidate)
			assertServerConfigResponse(t, w, http.StatusInternalServerError, "save_failed")
			if liveWrites != 1 || host.restarts != 0 || string(host.files[rawConfigTestDNSContainerKey]) != serving {
				t.Fatal("upload-error path changed the serving predecessor or did not attempt the live write")
			}
			if strings.Contains(w.Body.String(), "fixture ") {
				t.Fatal("response disclosed dependency output")
			}
			if tc.restoreFails {
				if string(host.files[path]) != candidate || string(host.files[path+".nexus-backup"]) != serving || string(host.files[path+".nexus-backup.saved"]) != old || !strings.Contains(w.Body.String(), "Recovery copies were retained") {
					t.Fatal("unresolved recovery was not reported with both predecessors retained")
				}
				assertServerConfigResponse(t, performServerConfigSave(t, router, id, "dns", candidate), http.StatusConflict, "apply_refused")
				if liveWrites != 1 || string(host.files[path+".nexus-backup.saved"]) != old {
					t.Fatal("retry overwrote the unresolved predecessor")
				}
			} else {
				if string(host.files[path]) != old {
					t.Fatal("previous saved text was not restored")
				}
				if _, present := host.files[path+".nexus-backup"]; present {
					t.Fatal("settled backup was not retired")
				}
			}
			if tc.committed && !recoveryDeadline {
				t.Fatal("compensation did not receive an independent deadline")
			}
		})
	}
}
