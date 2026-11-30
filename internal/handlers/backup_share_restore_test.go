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

// backupDownloadAs exports the panel through its HTTP surface as one role. The
// role matters: the metadata export is reachable by Support as well as Admin, so
// a payload assertion has to hold for both (#340 review).
func backupDownloadAs(t *testing.T, h *Handlers, role models.UserRole) []byte {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/settings/backup/download", nil)
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "backup-caller", Role: role,
	}))
	w := httptest.NewRecorder()
	setupFullSettingsRouter(h).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%s backup download = %d, want 200 (body: %s)", role, w.Code, w.Body.String())
	}
	return w.Body.Bytes()
}

// backupDownload exports the panel as an administrator.
func backupDownload(t *testing.T, h *Handlers) []byte {
	t.Helper()
	return backupDownloadAs(t, h, models.RoleAdmin)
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

// shareCallWithSession performs one request against the share endpoints carrying
// a share session for token, which is what a visitor who entered the password has.
func shareCallWithSession(h *Handlers, token, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		ShareAuthenticated: map[string]bool{token: true},
	}))
	w := httptest.NewRecorder()
	setupFullShareRouter(h).ServeHTTP(w, req)
	return w
}

// TestBackupExportCarriesNoShareVerifier is the AUD-340-01 regression: the
// metadata export is credential-free for every role that may download it, so no
// stored share password verifier may appear in the response bytes, while the
// non-secret protection indicator must.
func TestBackupExportCarriesNoShareVerifier(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const password = "ShareSecret123!"
	verifier := fixturePasswordHash(t, password)
	for _, seeded := range []struct {
		id, username string
		share        *string
	}{
		{"u-protected-other", "protectedother", &verifier},
		{"u-passwordless", "passwordlessother", nil},
	} {
		user := &models.User{
			ID: seeded.id, Username: seeded.username, PasswordHash: "login-hash",
			Role: models.RoleUser, Enabled: true, CreatedAt: time.Now(),
		}
		if seeded.share != nil {
			user.ShareEnabled = true
			user.SharePasswordHash = seeded.share
		}
		if _, err := db.CreateUser(ctx, user); err != nil {
			t.Fatalf("seed %s: %v", seeded.username, err)
		}
	}

	for _, role := range []models.UserRole{models.RoleSupport, models.RoleAdmin} {
		body := backupDownloadAs(t, h, role)

		// The verifier is the fixture's cost-12 bcrypt string. A response that
		// carries it hands reusable verification material to the caller, which is
		// exactly what the credential-free contract forbids.
		if strings.Contains(string(body), verifier) {
			t.Errorf("%s export leaked the share password verifier", role)
		}
		if strings.Contains(string(body), `"share_password_hash"`) {
			t.Errorf("%s export still carries a share_password_hash field", role)
		}

		// The indicator travels instead, and ordinary metadata survives, so the
		// assertions above are not passing on an empty payload.
		var payload models.BackupData
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("decode %s export: %v", role, err)
		}
		indicators := map[string]bool{}
		names := map[string]bool{}
		for _, um := range payload.Users {
			username, _ := um["username"].(string)
			names[username] = true
			switch um["id"] {
			case "u-protected-other":
				protected, ok := um["share_password_protected"].(bool)
				if !ok || !protected {
					t.Errorf("%s export: protected user indicator = %#v, want true", role, um["share_password_protected"])
				}
				indicators["protected"] = true
			case "u-passwordless":
				protected, ok := um["share_password_protected"].(bool)
				if !ok || protected {
					t.Errorf("%s export: passwordless user indicator = %#v, want explicit false", role, um["share_password_protected"])
				}
				indicators["passwordless"] = true
			}
		}
		if !indicators["protected"] || !indicators["passwordless"] {
			t.Errorf("%s export: missing indicator rows (protected=%v passwordless=%v)",
				role, indicators["protected"], indicators["passwordless"])
		}
		if !names["protectedother"] {
			t.Errorf("%s export lost ordinary user metadata", role)
		}
		for _, banned := range []string{"share_password_hash", "share_token"} {
			if strings.Contains(string(body), `"`+banned+`"`) {
				t.Errorf("%s export carries %q", role, banned)
			}
		}
	}
}

// TestBackupRoundTripRequiresFreshSharePassword covers issue #340 on a real
// export/import round trip with the credential-free payload: the archive states
// that a share was protected but cannot carry the verifier, so the restore
// disables the link, clears its token, counts it, and the owner sets a fresh
// password. The previously distributed token never resolves again.
func TestBackupRoundTripRequiresFreshSharePassword(t *testing.T) {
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
	if strings.Contains(string(archive), verifier) {
		t.Fatal("export carried the share password verifier")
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
	if got := restoredCounts(t, body)["shares_disabled_no_password"]; got != 1 {
		t.Errorf("shares_disabled_no_password = %d, want 1 for a protected archive entry", got)
	}

	restoredUser, err := dstDB.GetUserByUsername(ctx, "rtprotected")
	if err != nil || restoredUser == nil {
		t.Fatalf("restored user not found: %v", err)
	}
	if restoredUser.ShareEnabled {
		t.Error("a protected share cannot be restored protected, so it must be disabled")
	}
	if restoredUser.ShareToken != nil && *restoredUser.ShareToken != "" {
		t.Error("the previously distributed token must not survive the restore")
	}
	if restoredUser.SharePasswordHash != nil && *restoredUser.SharePasswordHash != "" {
		t.Error("a credential-free archive must not restore a password verifier")
	}

	// The old link is dead on the restored panel.
	if w := shareCall(dst, http.MethodGet, "/api/share/"+oldToken+"/connections"); w.Code != http.StatusForbidden {
		t.Errorf("old token connection list = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(dst, http.MethodPost, "/api/share/"+oldToken+"/config/rt-conn"); w.Code != http.StatusForbidden {
		t.Errorf("old token config download = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}

	// The required reissue: a fresh protected setup through the handler.
	const freshPassword = "FreshSharePass123!"
	code, freshToken := shareSetup(t, dst, restoredUser.ID, map[string]any{"enabled": true, "password": freshPassword})
	if code != http.StatusOK {
		t.Fatalf("fresh share setup = %d, want 200", code)
	}
	if freshToken == "" || freshToken == oldToken {
		t.Fatalf("fresh setup minted %q, want a token distinct from the archived %q", freshToken, oldToken)
	}
	if w := shareCall(dst, http.MethodGet, "/api/share/"+freshToken+"/connections"); w.Code != http.StatusUnauthorized {
		t.Errorf("connection list with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(dst, http.MethodPost, "/api/share/"+freshToken+"/config/rt-conn"); w.Code != http.StatusUnauthorized {
		t.Errorf("config download with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	wrongPass, _ := json.Marshal(map[string]any{"password": "not-the-share-password"})
	authW := httptest.NewRecorder()
	setupFullShareRouter(dst).ServeHTTP(authW, httptest.NewRequest(
		http.MethodPost, "/api/share/"+freshToken+"/auth", bytes.NewReader(wrongPass)))
	if authW.Code != http.StatusUnauthorized {
		t.Errorf("wrong share password = %d, want 401 (body: %s)", authW.Code, authW.Body.String())
	}
	rightPass, _ := json.Marshal(map[string]any{"password": freshPassword})
	authW = httptest.NewRecorder()
	setupFullShareRouter(dst).ServeHTTP(authW, httptest.NewRequest(
		http.MethodPost, "/api/share/"+freshToken+"/auth", bytes.NewReader(rightPass)))
	if authW.Code != http.StatusOK {
		t.Errorf("fresh share password = %d, want 200 (body: %s)", authW.Code, authW.Body.String())
	}
	if w := shareCallWithSession(dst, freshToken, http.MethodGet, "/api/share/"+freshToken+"/connections"); w.Code != http.StatusOK {
		t.Errorf("connection list with a share session = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
}

// TestRestoreProtectsAgainstLegacyTokenOnlyArchive covers the legacy shape: an
// archive that enables a share carrying a token and no protection metadata
// cannot be shown to be unprotected, so the token is revoked and counted.
func TestRestoreProtectsAgainstLegacyTokenOnlyArchive(t *testing.T) {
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
		t.Error("an enabled share with no protection metadata must not stay enabled")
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
	if dormant.ShareToken != nil && *dormant.ShareToken != "" {
		t.Error("a dormant legacy token must be retired: its password policy is unknown and a later enable must not revive it")
	}
	if !dormant.ShareProtectionPending {
		t.Error("a dormant share whose policy is unknown must require a fresh password before it can be enabled")
	}
	if strings.Contains(string(body), "dormant-token") {
		t.Error("the retired dormant token appeared in the restore result")
	}
	if got := restoredCounts(t, body)["shares_disabled_no_password"]; got != 1 {
		t.Errorf("shares_disabled_no_password = %d, want 1: only the enabled link was taken away", got)
	}
}

// TestRestorePasswordlessShareStaysUsable covers the archive that states a share
// had no password: it keeps that state and stays usable through its token.
func TestRestorePasswordlessShareStaysUsable(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const passwordlessToken = "passwordless-share-token"
	archive, err := json.Marshal(models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{{
			"id": "passwordless-user", "username": "passwordlessuser", "role": "user",
			"enabled": true, "share_enabled": true, "share_token": passwordlessToken,
			"share_password_protected": false,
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
// archive can carry: whether the share ends enabled, which token survives, whether
// protection is owed, and whether the entry counts as an interrupted link.
func TestRestoreBackupShare(t *testing.T) {
	cases := []struct {
		name        string
		entry       map[string]any
		wantEnabled bool
		wantToken   string
		wantPending bool
		wantCounted bool
	}{
		{
			name:        "protected share is written off, owes a password and counts",
			entry:       map[string]any{"share_enabled": true, "share_token": "t", "share_password_protected": true},
			wantPending: true, wantCounted: true,
		},
		{
			name:        "protected share without a token is still written off and counts",
			entry:       map[string]any{"share_enabled": true, "share_password_protected": true},
			wantPending: true, wantCounted: true,
		},
		{
			name:        "protected share the archive says was off owes a password but is not counted",
			entry:       map[string]any{"share_enabled": false, "share_password_protected": true},
			wantPending: true,
		},
		{
			name:        "stated passwordless share keeps its link",
			entry:       map[string]any{"share_enabled": true, "share_token": "pwless", "share_password_protected": false},
			wantEnabled: true, wantToken: "pwless",
		},
		{
			// An ordinary export drops the token of a live passwordless share, so
			// the restore disables a link someone already holds: counted.
			name:        "stated passwordless share without a token is disabled and counted",
			entry:       map[string]any{"share_enabled": true, "share_password_protected": false},
			wantCounted: true,
		},
		{
			name:      "stated passwordless share that was off keeps today's behaviour",
			entry:     map[string]any{"share_enabled": false, "share_token": "pwless-dormant", "share_password_protected": false},
			wantToken: "pwless-dormant",
		},
		{
			name:        "legacy enabled token without metadata is retired, owes a password and counts",
			entry:       map[string]any{"share_enabled": true, "share_token": "legacy"},
			wantPending: true, wantCounted: true,
		},
		{
			name:        "legacy enabled share without a token owes a password and counts",
			entry:       map[string]any{"share_enabled": true},
			wantPending: true, wantCounted: true,
		},
		{
			name:        "legacy dormant token is retired and owes a password, without counting",
			entry:       map[string]any{"share_enabled": false, "share_token": "dormant"},
			wantPending: true,
		},
		{
			name:  "legacy share with nothing to protect keeps today's behaviour",
			entry: map[string]any{"share_enabled": false},
		},
		{
			name:        "null indicator is treated as absent, not passwordless",
			entry:       map[string]any{"share_enabled": true, "share_token": "nullmeta", "share_password_protected": nil},
			wantPending: true, wantCounted: true,
		},
		{
			name:        "string indicator is not trusted as a bool",
			entry:       map[string]any{"share_enabled": true, "share_token": "stringmeta", "share_password_protected": "true"},
			wantPending: true, wantCounted: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &models.User{ShareEnabled: boolVal(tc.entry["share_enabled"])}
			got := restoreBackupShare(u, tc.entry)

			if got.enabled != tc.wantEnabled {
				t.Errorf("enabled = %v, want %v", got.enabled, tc.wantEnabled)
			}
			if token := tokenOrEmpty(got.token); token != tc.wantToken {
				t.Errorf("token = %q, want %q", token, tc.wantToken)
			}
			if got.pending != tc.wantPending {
				t.Errorf("pending = %v, want %v", got.pending, tc.wantPending)
			}
			if got.counted != tc.wantCounted {
				t.Errorf("counted = %v, want %v", got.counted, tc.wantCounted)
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
