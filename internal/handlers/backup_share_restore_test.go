package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// backupDownload exports the panel through its HTTP surface as an administrator.
func backupDownload(t *testing.T, h *Handlers) []byte {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/settings/backup/download", nil)
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "backup-admin", Role: models.RoleAdmin,
	}))
	w := httptest.NewRecorder()
	setupFullSettingsRouter(h).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("backup download = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	return w.Body.Bytes()
}

// backupRestore posts an archive through the restore endpoint as an administrator.
func backupRestore(t *testing.T, h *Handlers, archive []byte) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/settings/backup/restore", bytes.NewReader(archive))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "backup-admin", Role: models.RoleAdmin,
	}))
	w := httptest.NewRecorder()
	setupFullSettingsRouter(h).ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

// restoredCounts decodes the per-entity counts the restore reports.
func restoredCounts(t *testing.T, body []byte) map[string]int {
	t.Helper()
	var result struct {
		Restored map[string]int `json:"restored"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode restore result: %v (body: %s)", err, body)
	}
	return result.Restored
}

// shareCall performs one anonymous request against the share endpoints.
func shareCall(h *Handlers, method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	setupFullShareRouter(h).ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

// TestBackupRoundTripPreservesShareProtection covers issue #340 on a real
// export/import round trip: a protected share link must not come back as a
// token-only share, and the token distributed before the backup must not resolve
// on the restored panel.
func TestBackupRoundTripPreservesShareProtection(t *testing.T) {
	const (
		sharePassword = "ShareSecret123!"
		oldToken      = "share-token-before-restore"
	)
	verifier := fixturePasswordHash(t, sharePassword)

	src, srcDB, _ := setupTestHandlers(t)
	ctx := context.Background()
	token := oldToken
	if _, err := srcDB.CreateUser(ctx, &models.User{
		ID:                "rt-protected",
		Username:          "rtprotected",
		PasswordHash:      "login-hash",
		Role:              models.RoleUser,
		Enabled:           true,
		ShareEnabled:      true,
		ShareToken:        &token,
		SharePasswordHash: &verifier,
		CreatedAt:         time.Now(),
	}); err != nil {
		t.Fatalf("seed protected share: %v", err)
	}

	archive := backupDownload(t, src)
	if !strings.Contains(string(archive), verifier) {
		t.Fatal("export dropped the share password verifier: a restore cannot keep the link protected")
	}
	if strings.Contains(string(archive), oldToken) {
		t.Error("export carried the share bearer token")
	}

	dst, dstDB, _ := setupTestHandlers(t)
	status, body := backupRestore(t, dst, archive)
	if status != http.StatusOK {
		t.Fatalf("restore = %d, want 200 (body: %s)", status, body)
	}
	if strings.Contains(string(body), verifier) || strings.Contains(string(body), oldToken) {
		t.Error("restore result exposed share material")
	}
	if got := restoredCounts(t, body)["shares_disabled_no_password"]; got != 0 {
		t.Errorf("shares_disabled_no_password = %d, want 0 for an archive that states the requirement", got)
	}

	restoredUser, err := dstDB.GetUserByUsername(ctx, "rtprotected")
	if err != nil || restoredUser == nil {
		t.Fatalf("restored user not found: %v", err)
	}
	if restoredUser.SharePasswordHash == nil || *restoredUser.SharePasswordHash != verifier {
		t.Fatal("restore dropped the share password verifier")
	}
	if restoredUser.ShareToken != nil && *restoredUser.ShareToken != "" {
		t.Error("restore must not carry the previously distributed token forward")
	}
	if restoredUser.ShareEnabled {
		t.Error("a tokenless share must be restored disabled until the owner re-enables it")
	}

	// The old link must not resolve on the restored panel.
	if w := shareCall(dst, http.MethodGet, "/api/share/"+oldToken+"/connections"); w.Code != http.StatusForbidden {
		t.Errorf("old token connection list = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(dst, http.MethodPost, "/api/share/"+oldToken+"/config/rt-conn"); w.Code != http.StatusForbidden {
		t.Errorf("old token config download = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}

	// A deliberate re-enable mints a fresh token and must still demand the
	// restored password: that is what "the requirement survived" means.
	enableBody, _ := json.Marshal(map[string]any{"enabled": true})
	enableReq := httptest.NewRequest(http.MethodPost, "/api/users/"+restoredUser.ID+"/share/setup", bytes.NewReader(enableBody))
	enableReq = enableReq.WithContext(middleware.WithSession(enableReq.Context(), &models.SessionData{
		UserID: "backup-admin", Role: models.RoleAdmin,
	}))
	enableW := httptest.NewRecorder()
	setupFullUsersRouter(dst).ServeHTTP(enableW, enableReq)
	if enableW.Code != http.StatusOK {
		t.Fatalf("re-enable share = %d, want 200 (body: %s)", enableW.Code, enableW.Body.String())
	}
	var setup struct {
		ShareToken string `json:"share_token"`
	}
	if err := json.Unmarshal(enableW.Body.Bytes(), &setup); err != nil {
		t.Fatalf("decode re-enable result: %v", err)
	}
	if setup.ShareToken == "" || setup.ShareToken == oldToken {
		t.Fatalf("re-enable minted %q, want a fresh token distinct from the restored archive's %q", setup.ShareToken, oldToken)
	}

	if w := shareCall(dst, http.MethodGet, "/api/share/"+setup.ShareToken+"/connections"); w.Code != http.StatusUnauthorized {
		t.Errorf("connection list with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(dst, http.MethodPost, "/api/share/"+setup.ShareToken+"/config/rt-conn"); w.Code != http.StatusUnauthorized {
		t.Errorf("config download with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	wrongPass, _ := json.Marshal(map[string]any{"password": "not-the-share-password"})
	authW := httptest.NewRecorder()
	setupFullShareRouter(dst).ServeHTTP(authW, httptest.NewRequest(
		http.MethodPost, "/api/share/"+setup.ShareToken+"/auth", bytes.NewReader(wrongPass)))
	if authW.Code != http.StatusUnauthorized {
		t.Errorf("wrong share password = %d, want 401 (body: %s)", authW.Code, authW.Body.String())
	}
	rightPass, _ := json.Marshal(map[string]any{"password": sharePassword})
	authW = httptest.NewRecorder()
	setupFullShareRouter(dst).ServeHTTP(authW, httptest.NewRequest(
		http.MethodPost, "/api/share/"+setup.ShareToken+"/auth", bytes.NewReader(rightPass)))
	if authW.Code != http.StatusOK {
		t.Errorf("restored share password = %d, want 200 (body: %s)", authW.Code, authW.Body.String())
	}

	// With the share session the list is served, so the 401s above are the
	// password gate rather than a dead link.
	sessionReq := httptest.NewRequest(http.MethodGet, "/api/share/"+setup.ShareToken+"/connections", nil)
	sessionReq = sessionReq.WithContext(middleware.WithSession(sessionReq.Context(), &models.SessionData{
		ShareAuthenticated: map[string]bool{setup.ShareToken: true},
	}))
	sessionW := httptest.NewRecorder()
	setupFullShareRouter(dst).ServeHTTP(sessionW, sessionReq)
	if sessionW.Code != http.StatusOK {
		t.Errorf("connection list with a share session = %d, want 200 (body: %s)", sessionW.Code, sessionW.Body.String())
	}
}

// TestRestoreLegacyShareWithoutPasswordIsDisabled covers the settled policy for
// archives written before the export carried password metadata: an enabled share
// that carries a token and no verifier cannot be told apart from a protected
// one, so it is restored disabled with its token cleared and the count reaches
// the operator.
func TestRestoreLegacyShareWithoutPasswordIsDisabled(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const legacyToken = "legacy-distributed-share-token"
	archive, err := json.Marshal(models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{
			{
				"id": "legacy-protected", "username": "legacyshare", "role": "user",
				"enabled": true, "share_enabled": true, "share_token": legacyToken,
			},
			{
				// The policy keeps today's behaviour for a share the archive says
				// was off: nothing was reachable, so nothing is revoked or counted.
				"id": "dormant-share", "username": "dormantshare", "role": "user",
				"enabled": true, "share_enabled": false, "share_token": "dormant-token",
			},
		},
	})
	if err != nil {
		t.Fatalf("build legacy archive: %v", err)
	}

	status, body := backupRestore(t, h, archive)
	if status != http.StatusOK {
		t.Fatalf("restore = %d, want 200 (body: %s)", status, body)
	}
	if strings.Contains(string(body), legacyToken) || strings.Contains(string(body), "dormant-token") {
		t.Error("restore result exposed a share token")
	}
	if got := restoredCounts(t, body)["shares_disabled_no_password"]; got != 1 {
		t.Errorf("shares_disabled_no_password = %d, want 1", got)
	}

	legacy, err := db.GetUserByUsername(ctx, "legacyshare")
	if err != nil || legacy == nil {
		t.Fatalf("legacy user not restored: %v", err)
	}
	if legacy.ShareEnabled {
		t.Error("an enabled share with no password metadata must not stay enabled")
	}
	if legacy.ShareToken != nil && *legacy.ShareToken != "" {
		t.Error("its token must be cleared, or re-enabling the share would revive the distributed link")
	}

	if w := shareCall(h, http.MethodGet, "/api/share/"+legacyToken+"/connections"); w.Code != http.StatusForbidden {
		t.Errorf("legacy token connection list = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(h, http.MethodPost, "/api/share/"+legacyToken+"/config/legacy-conn"); w.Code != http.StatusForbidden {
		t.Errorf("legacy token config download = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}

	dormant, err := db.GetUserByUsername(ctx, "dormantshare")
	if err != nil || dormant == nil {
		t.Fatalf("dormant user not restored: %v", err)
	}
	if dormant.ShareEnabled {
		t.Error("a share the archive reported as off must stay off")
	}
	if dormant.ShareToken == nil || *dormant.ShareToken != "dormant-token" {
		t.Error("a share that was already off keeps today's behaviour, including its token")
	}
}

// TestRestorePasswordlessShareStaysUsable covers the other half of the settled
// policy: an archive that explicitly states a share had no password keeps it
// enabled and usable through its token.
func TestRestorePasswordlessShareStaysUsable(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const passwordlessToken = "passwordless-share-token"
	archive, err := json.Marshal(models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{{
			"id": "passwordless-user", "username": "passwordlessuser", "role": "user",
			"enabled": true, "share_enabled": true, "share_token": passwordlessToken,
			"share_password_hash": "",
		}},
	})
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}

	status, body := backupRestore(t, h, archive)
	if status != http.StatusOK {
		t.Fatalf("restore = %d, want 200 (body: %s)", status, body)
	}
	if got := restoredCounts(t, body)["shares_disabled_no_password"]; got != 0 {
		t.Errorf("shares_disabled_no_password = %d, want 0 for a stated passwordless share", got)
	}

	restoredUser, err := db.GetUserByUsername(ctx, "passwordlessuser")
	if err != nil || restoredUser == nil {
		t.Fatalf("passwordless user not restored: %v", err)
	}
	if !restoredUser.ShareEnabled {
		t.Error("a share the archive states is passwordless must stay enabled")
	}
	if restoredUser.ShareToken == nil || *restoredUser.ShareToken != passwordlessToken {
		t.Error("its token must survive the restore")
	}
	if restoredUser.SharePasswordHash != nil && *restoredUser.SharePasswordHash != "" {
		t.Error("a stated passwordless share must not gain a password verifier")
	}

	if w := shareCall(h, http.MethodGet, "/api/share/"+passwordlessToken+"/connections"); w.Code != http.StatusOK {
		t.Errorf("passwordless share connection list = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
}

// TestRestoreBackupShare pins the decision for each shape of share metadata an
// archive can carry, including the fail-safe reading of a null field.
func TestRestoreBackupShare(t *testing.T) {
	cases := []struct {
		name        string
		entry       map[string]any
		wantEnabled bool
		wantToken   string
		wantHash    string
		wantCounted bool
	}{
		{
			name:        "verifier and token are restored as archived",
			entry:       map[string]any{"share_enabled": true, "share_token": "t", "share_password_hash": "$2a$12$verifier"},
			wantEnabled: true, wantToken: "t", wantHash: "$2a$12$verifier",
		},
		{
			name:     "verifier without a token cannot stay enabled",
			entry:    map[string]any{"share_enabled": true, "share_password_hash": "$2a$12$verifier"},
			wantHash: "$2a$12$verifier",
		},
		{
			name:        "legacy enabled token without metadata is revoked",
			entry:       map[string]any{"share_enabled": true, "share_token": "legacy"},
			wantCounted: true,
		},
		{
			name:  "legacy enabled share without a token is already refused",
			entry: map[string]any{"share_enabled": true},
		},
		{
			name:      "share the archive reports as off keeps today's behaviour",
			entry:     map[string]any{"share_enabled": false, "share_token": "dormant"},
			wantToken: "dormant",
		},
		{
			name:        "explicit empty marker keeps a passwordless share enabled",
			entry:       map[string]any{"share_enabled": true, "share_token": "pwless", "share_password_hash": ""},
			wantEnabled: true, wantToken: "pwless",
		},
		{
			name:        "null metadata is treated as absent, not passwordless",
			entry:       map[string]any{"share_enabled": true, "share_token": "nullhash", "share_password_hash": nil},
			wantCounted: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &models.User{ShareEnabled: boolVal(tc.entry["share_enabled"])}
			counted := restoreBackupShare(u, tc.entry)

			if u.ShareEnabled != tc.wantEnabled {
				t.Errorf("ShareEnabled = %v, want %v", u.ShareEnabled, tc.wantEnabled)
			}
			if got := tokenOrEmpty(u.ShareToken); got != tc.wantToken {
				t.Errorf("ShareToken = %q, want %q", got, tc.wantToken)
			}
			if got := tokenOrEmpty(u.SharePasswordHash); got != tc.wantHash {
				t.Errorf("SharePasswordHash = %q, want %q", got, tc.wantHash)
			}
			if counted != tc.wantCounted {
				t.Errorf("counted = %v, want %v", counted, tc.wantCounted)
			}
		})
	}
}

// tokenOrEmpty renders a nullable string field for comparison, so a cleared
// value and an absent one are the same expectation.
func tokenOrEmpty(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}
