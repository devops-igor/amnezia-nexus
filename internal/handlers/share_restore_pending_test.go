package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// usersListEntry is the slice of the Users list response the Share dialog reads.
// The pending flag is asserted through this response rather than the Go model so
// the oracle is the contract the shipped controller actually consumes.
type usersListEntry struct {
	ID                     string  `json:"id"`
	Username               string  `json:"username"`
	ShareEnabled           bool    `json:"share_enabled"`
	ShareToken             *string `json:"share_token"`
	HasSharePassword       bool    `json:"has_share_password"`
	ShareProtectionPending bool    `json:"share_protection_pending"`
}

// listUserShare returns the list row for one username, as the affected admin.
func listUserShare(t *testing.T, h *Handlers, username string) usersListEntry {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/users?search="+username+"&role=all&page=1&size=12", nil)
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "share-admin", Role: models.RoleAdmin,
	}))
	w := httptest.NewRecorder()
	setupFullUsersRouter(h).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("users list = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	var payload struct {
		Users []usersListEntry `json:"users"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode users list: %v", err)
	}
	for _, entry := range payload.Users {
		if entry.Username == username {
			return entry
		}
	}
	t.Fatalf("users list has no row for %q (body: %s)", username, w.Body.String())
	return usersListEntry{}
}

// restoreArchive posts a backup archive through the restore endpoint and returns
// the counts the API reported.
func restoreArchive(t *testing.T, h *Handlers, backup models.BackupData) map[string]int {
	t.Helper()
	archive, err := json.Marshal(backup)
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}
	status, body := backupRestore(t, h, archive)
	if status != http.StatusOK {
		t.Fatalf("restore = %d, want 200 (body: %s)", status, body)
	}
	return restoredCounts(t, body)
}

// TestRestoredProtectedShareRequiresPasswordBeforeEnable is the AUD-340-02
// regression: a share whose password a restore could not carry records that
// protection is owed, and the setup handler refuses to enable it until a fresh
// password is supplied.
func TestRestoredProtectedShareRequiresPasswordBeforeEnable(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const archivedToken = "archived-protected-token"
	counts := restoreArchive(t, h, models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{{
			"id": "pending-share", "username": "pendingshare", "role": "user",
			"enabled": true, "share_enabled": true, "share_password_protected": true,
			"share_token": archivedToken,
		}},
	})
	if got := counts["shares_disabled_no_password"]; got != 1 {
		t.Errorf("shares_disabled_no_password = %d, want 1", got)
	}

	row := listUserShare(t, h, "pendingshare")
	if !row.ShareProtectionPending {
		t.Fatal("the restore must record that this share's protection cannot be re-established")
	}
	if row.ShareEnabled || row.ShareToken != nil || row.HasSharePassword {
		t.Fatalf("restored share row = enabled:%v token:%v password:%v, want disabled without credentials",
			row.ShareEnabled, row.ShareToken, row.HasSharePassword)
	}

	// The ordinary blank save the shipped modal performs: refused, not published.
	code, token := shareSetup(t, h, row.ID, map[string]any{"enabled": true})
	if code != http.StatusConflict {
		t.Errorf("blank enable of a pending share = %d, want 409 (share_password_required)", code)
	}
	if token != "" {
		t.Errorf("a refused enable returned token %q, want none", token)
	}
	if after := listUserShare(t, h, "pendingshare"); after.ShareEnabled || after.ShareToken != nil {
		t.Error("a refused enable changed the stored share")
	}

	// An explicit removal is not a password either: protecting the share is owed.
	if code, _ := shareSetup(t, h, row.ID, map[string]any{"enabled": true, "clear_password": true}); code != http.StatusConflict {
		t.Errorf("clear-and-enable of a pending share = %d, want 409", code)
	}

	// Disabling it again is allowed and keeps the requirement.
	if code, _ := shareSetup(t, h, row.ID, map[string]any{"enabled": false}); code != http.StatusOK {
		t.Errorf("disabling a pending share = %d, want 200", code)
	}
	if after := listUserShare(t, h, "pendingshare"); !after.ShareProtectionPending {
		t.Error("disabling the share must not drop the pending protection requirement")
	}

	// Supplying a fresh password satisfies it.
	const freshPassword = "FreshSharePass123!"
	code, freshToken := shareSetup(t, h, row.ID, map[string]any{"enabled": true, "password": freshPassword})
	if code != http.StatusOK || freshToken == "" {
		t.Fatalf("protected reissue = %d, token %q; want 200 with a token", code, freshToken)
	}
	if freshToken == archivedToken {
		t.Error("the reissue must mint a new token, not revive the archived one")
	}
	after := listUserShare(t, h, "pendingshare")
	if after.ShareProtectionPending {
		t.Error("a supplied password must clear the pending requirement")
	}
	if !after.ShareEnabled || !after.HasSharePassword {
		t.Fatal("the reissued share must be enabled with a verifier")
	}
	stored, err := db.GetUser(ctx, row.ID)
	if err != nil || stored == nil {
		t.Fatalf("reload reissued user: %v", err)
	}
	if !shareVerifierMatches(stored.SharePasswordHash, freshPassword) {
		t.Fatal("the reissued share does not accept the new password")
	}

	if w := shareCall(h, http.MethodGet, "/api/share/"+archivedToken+"/connections"); w.Code != http.StatusForbidden {
		t.Errorf("archived token list = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(h, http.MethodGet, "/api/share/"+freshToken+"/connections"); w.Code != http.StatusUnauthorized {
		t.Errorf("fresh token list without a share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCallWithSession(h, freshToken, http.MethodGet, "/api/share/"+freshToken+"/connections"); w.Code != http.StatusOK {
		t.Errorf("fresh token list with a share session = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
}

// TestLivePasswordlessShareStillEnablesWithBlank is the control for the pending
// rule: a live share that never lost a password keeps the round-2 contract.
func TestLivePasswordlessShareStillEnablesWithBlank(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	seedShareUser(t, h, "live-pwless", "livepwless", nil, nil, false)
	code, token := shareSetup(t, h, "live-pwless", map[string]any{"enabled": true, "password": ""})
	if code != http.StatusOK || token == "" {
		t.Fatalf("live blank enable = %d, token %q; want 200 with a token", code, token)
	}
	row := listUserShare(t, h, "livepwless")
	if !row.ShareEnabled || row.ShareProtectionPending {
		t.Error("a live passwordless share must enable normally and never become pending")
	}
	stored, err := db.GetUser(ctx, "live-pwless")
	if err != nil || stored == nil {
		t.Fatalf("reload: %v", err)
	}
	if !stored.ShareEnabled {
		t.Error("the live share must be stored enabled")
	}
}

// TestDormantLegacyTokenIsRetiredOnRestore is the AUD-340-04 regression: an old
// panel wrote a token without password metadata and may have left the share off.
// That bearer must not survive the restore in any usable form.
func TestDormantLegacyTokenIsRetiredOnRestore(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const dormantToken = "dormant-legacy-bearer"
	counts := restoreArchive(t, h, models.BackupData{
		FormatVersion: 2,
		Users: []map[string]any{{
			"id": "dormant-legacy", "username": "dormantlegacy", "role": "user",
			"enabled": true, "share_enabled": false, "share_token": dormantToken,
		}},
	})
	if got := counts["shares_disabled_no_password"]; got != 0 {
		t.Errorf("shares_disabled_no_password = %d, want 0: the share was already off", got)
	}

	row := listUserShare(t, h, "dormantlegacy")
	if row.ShareEnabled {
		t.Error("a dormant unknown-policy share must stay disabled")
	}
	if row.ShareToken != nil && *row.ShareToken != "" {
		t.Errorf("the dormant token survived the restore as %q", *row.ShareToken)
	}
	if !row.ShareProtectionPending {
		t.Error("an unknown-policy share must require a fresh password before it can be enabled")
	}

	// No row anywhere still carries the old bearer.
	var holders int
	if err := db.SQLDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE share_token = ?", dormantToken).Scan(&holders); err != nil {
		t.Fatalf("scan for the retired token: %v", err)
	}
	if holders != 0 {
		t.Errorf("%d row(s) still carry the retired token", holders)
	}
	if byToken, _ := db.GetUserByShareToken(ctx, dormantToken); byToken != nil {
		t.Error("the public token lookup still resolves the retired bearer")
	}

	// A later protected enable mints a different link and leaves the old one dead.
	code, freshToken := shareSetup(t, h, row.ID, map[string]any{"enabled": true, "password": "NewDormantPass123!"})
	if code != http.StatusOK || freshToken == "" {
		t.Fatalf("re-enable with a password = %d, token %q; want 200 with a token", code, freshToken)
	}
	if freshToken == dormantToken {
		t.Error("the re-enable reused the retired token")
	}
	if w := shareCall(h, http.MethodGet, "/api/share/"+dormantToken+"/connections"); w.Code != http.StatusForbidden {
		t.Errorf("retired token list = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(h, http.MethodPost, "/api/share/"+dormantToken+"/config/cfg-1"); w.Code != http.StatusForbidden {
		t.Errorf("retired token config = %d, want 403 (body: %s)", w.Code, w.Body.String())
	}
}

// TestRestoreCountsTokenlessEnabledEntry is the AUD-340-03 regression at the
// API boundary: a pre-indicator v2 archive enables a share and carries no token,
// and the restore must still count the link the operator has to reissue.
func TestRestoreCountsTokenlessEnabledEntry(t *testing.T) {
	h, _, _ := setupTestHandlers(t)

	// The API count, the audit event and the Settings notice are three views of
	// one number; capture the audit line so they cannot drift apart silently.
	var auditLog bytes.Buffer
	originalLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&auditLog, nil)))
	t.Cleanup(func() { slog.SetDefault(originalLogger) })

	counts := restoreArchive(t, h, models.BackupData{
		FormatVersion: 2,
		Users: []map[string]any{
			{
				"id": "v2-tokenless", "username": "v2tokenless", "role": "user",
				"enabled": true, "share_enabled": true,
			},
			{
				// A stated passwordless share that the archive says was off is not
				// counted: nothing was taken away.
				"id": "v2-passwordless", "username": "v2passwordless", "role": "user",
				"enabled": true, "share_enabled": false, "share_password_protected": false,
			},
		},
	})
	if got := counts["shares_disabled_no_password"]; got != 1 {
		t.Errorf("shares_disabled_no_password = %d, want 1 (only the unknown-provenance link)", got)
	}

	row := listUserShare(t, h, "v2tokenless")
	if row.ShareEnabled || row.ShareToken != nil {
		t.Error("a tokenless enabled entry must be restored disabled")
	}
	if !row.ShareProtectionPending {
		t.Error("an entry whose protection is unknown must require a fresh password")
	}
	if passwordless := listUserShare(t, h, "v2passwordless"); passwordless.ShareProtectionPending {
		t.Error("a stated passwordless share must not owe a password")
	}
	if logged := auditLog.String(); !strings.Contains(logged, "shares_disabled_no_password=1") {
		t.Errorf("the audit event does not report the same count as the API (log: %s)", logged)
	}
}

// TestShareSetupReportsFailedWrite is the AUD-340-05 regression: when the store
// rejects the password write, the caller must see an error and the durable state
// must be unchanged.
func TestShareSetupReportsFailedWrite(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	seedShareUser(t, h, "write-fail", "writefail", nil, nil, false)

	// Reject only updates that carry a verifier, after reads have succeeded.
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER reject_share_password
		BEFORE UPDATE ON users
		WHEN NEW.share_password_hash IS NOT NULL AND NEW.share_password_hash != ''
		BEGIN SELECT RAISE(ABORT, 'write rejected by fixture'); END`); err != nil {
		t.Fatalf("install write-rejecting trigger: %v", err)
	}

	code, token := shareSetup(t, h, "write-fail", map[string]any{"enabled": true, "password": "CannotBeSaved123!"})
	if code != http.StatusInternalServerError {
		t.Errorf("rejected password write = %d, want 500: a failed save must not report success", code)
	}
	if token != "" {
		t.Errorf("failed save returned token %q, want none", token)
	}
	if after := listUserShare(t, h, "writefail"); after.ShareEnabled || after.ShareToken != nil || after.HasSharePassword {
		t.Error("a failed save must leave the stored share unchanged")
	}

	// Control: with the rejection lifted the same request succeeds and persists.
	if _, err := db.ExecContext(ctx, "DROP TRIGGER reject_share_password"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	code, token = shareSetup(t, h, "write-fail", map[string]any{"enabled": true, "password": "CannotBeSaved123!"})
	if code != http.StatusOK || token == "" {
		t.Fatalf("control save = %d, token %q; want 200 with a token", code, token)
	}
	stored, err := db.GetUser(ctx, "write-fail")
	if err != nil || stored == nil {
		t.Fatalf("reload: %v", err)
	}
	if !stored.ShareEnabled || !shareVerifierMatches(stored.SharePasswordHash, "CannotBeSaved123!") {
		t.Error("the control save did not persist the share")
	}
}

// TestPendingStateSurvivesRestoreOfADisabledKnownProtectedShare keeps the shape
// where the archive states the share was off but protected: it still owes a
// password, and it is not counted because no link was live.
func TestPendingStateSurvivesRestoreOfADisabledKnownProtectedShare(t *testing.T) {
	h, _, _ := setupTestHandlers(t)

	counts := restoreArchive(t, h, models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{{
			"id": "off-protected", "username": "offprotected", "role": "user",
			"enabled": true, "share_enabled": false, "share_password_protected": true,
		}},
	})
	if got := counts["shares_disabled_no_password"]; got != 0 {
		t.Errorf("shares_disabled_no_password = %d, want 0 for a share that was already off", got)
	}
	row := listUserShare(t, h, "offprotected")
	if !row.ShareProtectionPending {
		t.Error("a known-protected share must owe a password even when the archive had it off")
	}
	if code, _ := shareSetup(t, h, row.ID, map[string]any{"enabled": true}); code != http.StatusConflict {
		t.Errorf("blank enable = %d, want 409", code)
	}
	if code, token := shareSetup(t, h, row.ID, map[string]any{"enabled": true, "password": "OffSharePass123!"}); code != http.StatusOK || strings.TrimSpace(token) == "" {
		t.Errorf("protected enable = %d, token %q; want 200 with a token", code, token)
	}
}

// TestPendingProtectionSurvivesAReExport keeps the requirement honest across a
// second backup cycle: a pending share must still be described as protected, so
// restoring that later export cannot enable it without a password.
func TestPendingProtectionSurvivesAReExport(t *testing.T) {
	src, _, _ := setupTestHandlers(t)
	restoreArchive(t, src, models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{{
			"id": "re-export", "username": "reexport", "role": "user",
			"enabled": true, "share_enabled": true, "share_password_protected": true,
		}},
	})

	archive := backupDownload(t, src)
	if strings.Contains(string(archive), `"share_password_hash"`) || strings.Contains(string(archive), "$2a$") {
		t.Fatal("the export carried a verifier")
	}
	var payload models.BackupData
	if err := json.Unmarshal(archive, &payload); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	indicator := false
	for _, um := range payload.Users {
		if um["id"] != "re-export" {
			continue
		}
		indicator, _ = um["share_password_protected"].(bool)
	}
	if !indicator {
		t.Fatal("an export of a share whose protection is owed claimed it was passwordless")
	}

	dst, _, _ := setupTestHandlers(t)
	restoreArchive(t, dst, payload)
	row := listUserShare(t, dst, "reexport")
	if !row.ShareProtectionPending {
		t.Fatal("the second restore must re-arm the pending protection requirement")
	}
	if code, _ := shareSetup(t, dst, row.ID, map[string]any{"enabled": true}); code != http.StatusConflict {
		t.Errorf("blank enable after the second restore = %d, want 409", code)
	}
}
