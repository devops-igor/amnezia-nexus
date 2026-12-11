package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// awgBackupDownload drives the production backup route and the production
// Admin-or-Support middleware for one role. The middleware is the same handler
// the panel mounts, so a role that is authorized in production is authorized
// here and the export body is the one an operator would receive.
func awgBackupDownload(t *testing.T, h *Handlers, role models.UserRole) *httptest.ResponseRecorder {
	t.Helper()
	r := chi.NewRouter()
	r.With(middleware.RequireAdminOrSupport).Get("/api/settings/backup/download", h.DownloadBackupHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/settings/backup/download", nil)
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "backup-fixture-" + string(role),
		Role:   role,
	}))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// awgBackupServers decodes the exported server records from a backup body.
func awgBackupServers(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var payload struct {
		FormatVersion int              `json:"format_version"`
		Servers       []map[string]any `json:"servers"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode the backup body: %v; body=%s", err, string(body))
	}
	if payload.FormatVersion != 2 {
		t.Fatalf("backup format_version = %d, want 2", payload.FormatVersion)
	}
	if len(payload.Servers) != 1 {
		t.Fatalf("backup carries %d server records, want 1: %s", len(payload.Servers), string(body))
	}
	return payload.Servers
}

// assertBackupOmitsAWGKey fails when the live header-protection key reached the
// export, either as the exact stored value or (for the seed) as its raw bytes.
func assertBackupOmitsAWGKey(t *testing.T, label string, body []byte, key string) {
	t.Helper()
	if key == "" {
		return
	}
	if bytes.Contains(body, []byte(key)) {
		t.Errorf("%s export carries the live header-protection key", label)
	}
}

// A credential-free export must not carry the live AWG header-protection key
// under any spelling the panel's readers resolve it from.
//
// The install reconciliation fills every stored spelling of a verified
// parameter, and the readers normalize case and the separators this codebase
// treats as insignificant, so a record imported or restored with a separator
// variant such as `header-protection-key` is a spelling the writer populates.
// The export scrub decides what a credential is by leaf name, so an equality
// test that only knows the shipped names discloses the live symmetric key in an
// artifact that declares credentials are excluded — for Administrators and for
// the expressly supported Support download.
//
// Every arm runs the real install through the real router, reloads the row
// through SQLite, and downloads the backup through the production
// Admin-or-Support middleware.
func TestBackupExportOmitsLiveAWGHeaderProtectionKey(t *testing.T) {
	const (
		port          = "55424"
		aliasSpelling = "header-protection-key"
	)
	// A 32-byte value under the spellings the record carries before the request.
	// It is what the readers resolve before the reconcile and what the reconcile
	// replaces with the verified key.
	staleKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5b}, 32))

	cases := []struct {
		name string
		// headerProtection is the installation the request describes and the
		// host serves.
		headerProtection bool
		// seedAlias stores the separator variant (as a restored/imported record
		// does) instead of only the canonical spelling.
		seedAlias bool
		// install runs the real install; a pre-install export has no record to
		// refresh.
		install bool
	}{
		{name: "enabled_separator_alias", headerProtection: true, seedAlias: true, install: true},
		{name: "enabled_canonical_only", headerProtection: true, seedAlias: false, install: true},
		{name: "disabled_key_removed", headerProtection: false, seedAlias: true, install: true},
		{name: "before_install", headerProtection: true, seedAlias: false, install: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved := awgVerifiedHostConfig(t, port, tc.headerProtection)
			verified, _, err := awg.ParseServerConfig(saved)
			if err != nil {
				t.Fatalf("parse the installed configuration: %v", err)
			}
			liveKey := verified["header_protection_key"]
			if tc.headerProtection != (liveKey != "") {
				t.Fatalf("fixture: header protection enabled=%v but the configuration key is %q", tc.headerProtection, liveKey)
			}

			mock := awgConvergedHostMock(saved, `{"55424/udp":[{"HostIp":"0.0.0.0","HostPort":"55424"}]}`)
			h, db, _ := setupTestHandlersWithMockSSH(t, mock)
			ctx := context.Background()

			protocols := map[string]any{"other": "retained"}
			if tc.install {
				record := map[string]any{"installed": true, "port": port}
				record["awg_params"] = map[string]any{}
				if tc.seedAlias {
					record["awg_params"] = map[string]any{aliasSpelling: staleKey}
				} else {
					record["header_protection_key"] = staleKey
				}
				protocols["awg"] = record
			}

			id, err := db.CreateServer(ctx, &models.Server{
				Name:      "Backup-Leak-Fixture",
				Host:      "198.51.100.94",
				SSHUser:   "root",
				Protocols: protocols,
			})
			if err != nil {
				t.Fatalf("create the server: %v", err)
			}

			if tc.install {
				headerProtection := tc.headerProtection
				status, resp, body := postInstallRequestThroughRouter(t, h, id, models.InstallProtocolRequest{
					Protocol:            "awg",
					Port:                port,
					AWGHeaderProtection: &headerProtection,
				})
				if status != http.StatusOK || resp.Error != "" {
					t.Fatalf("the install returned %d with %q: %s", status, resp.Error, body)
				}
			}

			reloaded, err := db.GetServer(ctx, id)
			if err != nil || reloaded == nil {
				t.Fatalf("reload the server: %v", err)
			}
			// Guard the fixture: the export can only be shown to redact the key
			// when the durable record actually carries it after the request.
			if tc.install && tc.headerProtection {
				meta, ok := reloaded.Protocols["awg"].(map[string]any)
				if !ok {
					t.Fatalf("the install left no AWG record: %v", reloaded.Protocols)
				}
				carried := false
				for _, container := range awgStoredParameterMaps(meta) {
					if got := health.ExtractHeaderProtectionKey(container); got == liveKey {
						carried = true
					}
				}
				if !carried {
					t.Fatalf("fixture: the durable record does not carry the verified key: %v", meta)
				}
				if tc.seedAlias {
					aliasOnly := map[string]any{aliasSpelling: meta["awg_params"].(map[string]any)[aliasSpelling]}
					if got := health.ExtractHeaderProtectionKey(aliasOnly); got != liveKey {
						t.Fatalf("fixture: the separator alias does not carry the verified key: %v", meta["awg_params"])
					}
				}
			}

			for _, role := range []models.UserRole{models.RoleAdmin, models.RoleSupport} {
				w := awgBackupDownload(t, h, role)
				if w.Code != http.StatusOK {
					t.Fatalf("%s backup download = %d: %s", role, w.Code, w.Body.String())
				}
				if got := w.Header().Get("X-Backup-Credentials-Excluded"); got != "true" {
					t.Errorf("%s export does not declare credentials excluded: %q", role, got)
				}
				assertBackupOmitsAWGKey(t, string(role), w.Body.Bytes(), liveKey)

				// Positive control: the export is still the ordinary backup with
				// public server metadata, not an empty or broken payload.
				servers := awgBackupServers(t, w.Body.Bytes())
				if name, _ := servers[0]["name"].(string); name != "Backup-Leak-Fixture" {
					t.Errorf("%s export server name = %q, want the exported server", role, name)
				}
				if host, _ := servers[0]["host"].(string); host != "198.51.100.94" {
					t.Errorf("%s export server host = %q, want the public host", role, host)
				}
				exported, ok := servers[0]["protocols"].(map[string]any)
				if !ok {
					t.Fatalf("%s export carries no protocols object: %v", role, servers[0])
				}
				if exported["other"] != "retained" {
					t.Errorf("%s export dropped the unrelated protocol record: %v", role, exported)
				}
			}
		})
	}
}

// The export boundary is unchanged for callers that may not download at all: a
// role below Support is refused, so the redaction change cannot have widened who
// receives an export.
func TestBackupExportRefusesUserRoleForAWGKey(t *testing.T) {
	saved := awgVerifiedHostConfig(t, "55424", true)
	verified, _, err := awg.ParseServerConfig(saved)
	if err != nil {
		t.Fatalf("parse the installed configuration: %v", err)
	}
	liveKey := verified["header_protection_key"]
	if liveKey == "" {
		t.Fatal("fixture: the enabled configuration carries no header-protection key")
	}

	h, _, _ := setupTestHandlersWithMockSSH(t, awgConvergedHostMock(saved, `{"55424/udp":[{"HostIp":"0.0.0.0","HostPort":"55424"}]}`))
	w := awgBackupDownload(t, h, models.RoleUser)
	if w.Code != http.StatusForbidden {
		t.Fatalf("User backup download = %d, want 403: %s", w.Code, w.Body.String())
	}
	assertBackupOmitsAWGKey(t, "User refusal", w.Body.Bytes(), liveKey)
}
