package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/web"
)

var usersScriptTag = regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`)

// usersPageScripts returns the page's own scripts in document order, external and
// inline alike. The inline block carries window.usersPageData, which the page
// module reads at eval time; loading only the external files leaves the controller
// believing it renders for a non-administrator.
func usersPageScripts(t *testing.T, page string) []string {
	t.Helper()
	var out []string
	for _, m := range usersScriptTag.FindAllStringSubmatch(page, -1) {
		attrs, body := m[1], m[2]
		src := regexp.MustCompile(`src="([^"]+)"`).FindStringSubmatch(attrs)
		if len(src) == 0 {
			if strings.TrimSpace(body) != "" {
				out = append(out, body)
			}
			continue
		}
		path := strings.SplitN(src[1], "?", 2)[0]
		if path == "/static/js/qrcode.min.js" {
			continue
		}
		file, err := web.StaticFS.ReadFile(strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatalf("the rendered Users page loads %s, which is not embedded: %v", path, err)
		}
		out = append(out, string(file))
	}
	return out
}

// renderUsersPageFor renders the real Users page for one role.
func renderUsersPageFor(t *testing.T, h *Handlers, role models.UserRole) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/users", nil)
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "users-page-caller", Username: "usersadmin", Role: role,
	}))
	w := httptest.NewRecorder()
	h.UsersPageHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /users = %d, want 200", w.Code)
	}
	return w.Body.String()
}

// usersShareHarnessServer exposes the user list and the share-setup endpoint the
// Share modal posts to, with an administrator session on every request.
func usersShareHarnessServer(t *testing.T, h *Handlers) *httptest.Server {
	t.Helper()
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx := middleware.WithSession(req.Context(), &models.SessionData{
				UserID: "admin-1", Username: "admin", Role: models.RoleAdmin,
			})
			next.ServeHTTP(w, req.WithContext(ctx))
		})
	})
	r.Get("/api/users", h.ListUsersHandler)
	r.Post("/api/users/{user_id}/share/setup", h.SetupUserShareHandler)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

// runUsersShareScenario renders the real Users page and runs scenario against it,
// with the shipped users.js serializer driving the real handler over HTTP.
func runUsersShareScenario(t *testing.T, h *Handlers, username, scenario string) string {
	t.Helper()
	node := gigahostOrderStatusNode(t)
	page := renderUsersPageFor(t, h, models.RoleAdmin)
	srv := usersShareHarnessServer(t, h)

	enRaw, err := web.TranslationsFS.ReadFile("translations/en.json")
	if err != nil {
		t.Fatalf("read en dictionary: %v", err)
	}
	var dict map[string]string
	if err := json.Unmarshal(enRaw, &dict); err != nil {
		t.Fatalf("decode en dictionary: %v", err)
	}
	var scripts []map[string]string
	for _, source := range usersPageScripts(t, page) {
		scripts = append(scripts, map[string]string{"source": source})
	}
	cfg, err := json.Marshal(map[string]any{
		"page": page, "base": srv.URL, "dict": dict, "scripts": scripts,
		"path": "/users", "username": username,
	})
	if err != nil {
		t.Fatalf("encode harness config: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "harness.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatalf("write harness config: %v", err)
	}

	script := gigahostOrderStatusJSDOMBootstrap +
		"\nconst CFG = JSON.parse(fs.readFileSync(process.env.USERS_HARNESS_CFG, 'utf8'));\n" +
		settingsHarnessHead +
		"\n(async () => {\nawait ready;\n" + scenario +
		"\nconsole.log('USERS_SCENARIO_OK');\nw.close();\nprocess.exit(0);\n})().catch(err => { console.error(err && err.stack || err); process.exit(1); });\n"

	cmd := exec.Command(node)
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append(os.Environ(), "USERS_HARNESS_CFG="+cfgPath)
	out, combinedErr := cmd.CombinedOutput()
	if strings.Contains(string(out), "JSDOM_NOT_AVAILABLE") {
		t.Skip("jsdom is not available in this Node environment")
	}
	if combinedErr != nil || !strings.Contains(string(out), "USERS_SCENARIO_OK") {
		t.Fatalf("users scenario failed: %v\n%s", combinedErr, out)
	}
	return string(out)
}

// openShareRowScenario is the prologue every scenario shares: wait for the real
// list render, take the share button's own dataset (what the inline handler
// passes), and open the modal through the shipped controller.
const openShareRowScenario = `
const buttons = Array.from(doc.querySelectorAll('button[data-haspassword]'));
if (!buttons.length) throw new Error('no share button rendered for the user list');
const btn = buttons.find(b => b.dataset.username === CFG.username);
if (!btn) throw new Error('no share button rendered for ' + CFG.username);
const dataset = Object.assign({}, btn.dataset);
w.openShareModal(dataset);
const clearRow = doc.getElementById('shareClearPasswordRow');
const clearBox = doc.getElementById('shareClearPassword');
`

// TestShippedShareSerializerKeepsProtectionOnBlankReenable is the AUD-340-02
// regression on the shipped path: the operator opens the restored user's Share
// modal, enables the link and leaves the password blank, and the stored verifier
// survives so the link still demands the password.
func TestShippedShareSerializerKeepsProtectionOnBlankReenable(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const sharePassword = "ShareSecret123!"
	verifier := fixturePasswordHash(t, sharePassword)
	seedShareUser(t, h, "ui-blank-keep", "uiblankkeep", &verifier, nil, false)

	scenario := openShareRowScenario + `
assert.strictEqual(dataset.haspassword, 'true', 'the rendered row must report the stored password');
assert.ok(clearBox, 'the shipped share modal has no remove-password control');
assert.notStrictEqual(clearRow.style.display, 'none', 'a share with a password offers the remove control');
assert.strictEqual(clearBox.checked, false, 'the remove control is never pre-selected');
toggle('shareEnabled', true);
// The documented ordinary re-enable: enable and leave the new password blank.
assert.strictEqual(doc.getElementById('sharePassword').value, '');
await w.saveShareSetup();
await until(() => !doc.getElementById('shareUserModal').classList.contains('active'), 'share modal to close');
`
	runUsersShareScenario(t, h, "uiblankkeep", scenario)

	stored, err := db.GetUser(ctx, "ui-blank-keep")
	if err != nil || stored == nil {
		t.Fatalf("reload user: %v", err)
	}
	if !stored.ShareEnabled {
		t.Error("the share must be enabled after the ordinary re-enable")
	}
	if stored.ShareToken == nil || *stored.ShareToken == "" {
		t.Fatal("the re-enable must mint a share token")
	}
	if !shareVerifierMatches(stored.SharePasswordHash, sharePassword) {
		t.Fatal("the shipped re-enable cleared the stored verifier")
	}

	token := *stored.ShareToken
	if w := shareCall(h, http.MethodGet, "/api/share/"+token+"/connections"); w.Code != http.StatusUnauthorized {
		t.Errorf("connection list with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(h, http.MethodPost, "/api/share/"+token+"/config/ui-cfg-1"); w.Code != http.StatusUnauthorized {
		t.Errorf("config download with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCallWithSession(h, token, http.MethodGet, "/api/share/"+token+"/connections"); w.Code != http.StatusOK {
		t.Errorf("connection list with a share session = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
}

// TestShippedShareSerializerClearsOnlyWhenChosen covers the other half of the
// contract: removal happens through the explicit control, and nowhere else.
func TestShippedShareSerializerClearsOnlyWhenChosen(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const sharePassword = "ShareSecret123!"
	verifier := fixturePasswordHash(t, sharePassword)
	seedShareUser(t, h, "ui-clear", "uiclear", &verifier, nil, true)

	scenario := openShareRowScenario + `
assert.strictEqual(dataset.haspassword, 'true', 'the rendered row must report the stored password');
assert.ok(clearBox, 'the shipped share modal has no remove-password control');
clearBox.checked = true;
toggle('shareEnabled', true);
await w.saveShareSetup();
await until(() => !doc.getElementById('shareUserModal').classList.contains('active'), 'share modal to close');
`
	runUsersShareScenario(t, h, "uiclear", scenario)

	stored, err := db.GetUser(ctx, "ui-clear")
	if err != nil || stored == nil {
		t.Fatalf("reload user: %v", err)
	}
	if stored.SharePasswordHash != nil && *stored.SharePasswordHash != "" {
		t.Error("the explicit remove control did not clear the verifier")
	}
	if stored.ShareToken == nil || *stored.ShareToken == "" {
		t.Fatal("the share must still carry a token")
	}
	if w := shareCall(h, http.MethodGet, "/api/share/"+*stored.ShareToken+"/connections"); w.Code != http.StatusOK {
		t.Errorf("passwordless share connection list = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
}

// TestShippedShareSerializerAfterProtectedRestore follows the workflow the
// operator is told to perform: a protected archive restores the link disabled,
// the owner sets a fresh password through the dialog, and a later ordinary
// enable with a blank field keeps it.
func TestShippedShareSerializerAfterProtectedRestore(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	archive, err := json.Marshal(models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{{
			"id": "ui-restored", "username": "uirestored", "role": "user",
			"enabled": true, "share_enabled": true, "share_password_protected": true,
		}},
	})
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}
	status, body := backupRestore(t, h, archive)
	if status != http.StatusOK {
		t.Fatalf("restore = %d, want 200 (body: %s)", status, body)
	}
	if got := restoredCounts(t, body)["shares_disabled_no_password"]; got != 1 {
		t.Fatalf("shares_disabled_no_password = %d, want 1", got)
	}

	// The restore cannot bring the verifier back, so the dialog offers no remove
	// control; the operator sets a fresh password.
	setPassword := openShareRowScenario + `
assert.strictEqual(dataset.haspassword, 'false', 'a restored protected share has no verifier to keep');
assert.ok(!clearBox || clearRow.style.display === 'none', 'nothing to remove, so no remove control is offered');
toggle('shareEnabled', true);
type('sharePassword', 'FreshSharePass123!');
await w.saveShareSetup();
await until(() => !doc.getElementById('shareUserModal').classList.contains('active'), 'share modal to close');
`
	runUsersShareScenario(t, h, "uirestored", setPassword)

	stored, err := db.GetUser(ctx, "ui-restored")
	if err != nil || stored == nil {
		t.Fatalf("reload restored user: %v", err)
	}
	if !stored.ShareEnabled || stored.ShareToken == nil {
		t.Fatal("the fresh setup must enable the share with a token")
	}
	if !shareVerifierMatches(stored.SharePasswordHash, "FreshSharePass123!") {
		t.Fatal("the fresh password was not stored")
	}
	firstToken := *stored.ShareToken

	// A later ordinary enable toggle with a blank password must keep it.
	blankToggle := openShareRowScenario + `
assert.strictEqual(dataset.haspassword, 'true', 'the fresh password must be reported by the list');
toggle('shareEnabled', true);
await w.saveShareSetup();
await until(() => !doc.getElementById('shareUserModal').classList.contains('active'), 'share modal to close');
`
	runUsersShareScenario(t, h, "uirestored", blankToggle)

	stored, err = db.GetUser(ctx, "ui-restored")
	if err != nil || stored == nil {
		t.Fatalf("reload restored user after toggle: %v", err)
	}
	if !shareVerifierMatches(stored.SharePasswordHash, "FreshSharePass123!") {
		t.Fatal("the later blank enable removed the fresh password")
	}
	if stored.ShareToken == nil || *stored.ShareToken != firstToken {
		t.Error("an ordinary enable toggle must keep the existing token")
	}
	if w := shareCall(h, http.MethodGet, "/api/share/"+firstToken+"/connections"); w.Code != http.StatusUnauthorized {
		t.Errorf("connection list with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCallWithSession(h, firstToken, http.MethodGet, "/api/share/"+firstToken+"/connections"); w.Code != http.StatusOK {
		t.Errorf("connection list with a share session = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
}

// TestShippedShareSerializerRefusesFirstBlankSaveAfterRestore is the AUD-340-02
// regression at the shipped boundary: the real restore leaves a pending share, and
// the ordinary first save through the Users dialog (enable, blank password) must
// not publish it and must say why.
func TestShippedShareSerializerRefusesFirstBlankSaveAfterRestore(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	archive, err := json.Marshal(models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{{
			"id": "ui-pending", "username": "uipending", "role": "user",
			"enabled": true, "share_enabled": true, "share_password_protected": true,
		}},
	})
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}
	if status, body := backupRestore(t, h, archive); status != http.StatusOK {
		t.Fatalf("restore = %d, want 200 (body: %s)", status, body)
	}

	blankSave := openShareRowScenario + `
assert.strictEqual(dataset.pending, 'true', 'the row must report the pending protection requirement');
assert.strictEqual(dataset.haspassword, 'false', 'a restored protected share has no verifier');
assert.strictEqual(doc.getElementById('sharePassword').required, true, 'the dialog must require a password');
assert.strictEqual(doc.getElementById('sharePassword').placeholder, '', 'the dialog must not invite an empty save');
assert.strictEqual(clearRow ? clearRow.style.display : 'none', 'none', 'there is nothing to remove');
toggle('shareEnabled', true);
const before = toasts.length;
await w.saveShareSetup();
await until(() => toasts.length > before, 'the pending-password message');
assert.strictEqual(toasts[toasts.length - 1].message, CFG.dict.share_password_pending_hint,
  'the operator must be told a password is required');
assert.strictEqual(doc.getElementById('shareUserModal').classList.contains('active'), true,
  'the dialog stays open so the operator can supply the password');
`
	runUsersShareScenario(t, h, "uipending", blankSave)

	stored, err := db.GetUser(ctx, "ui-pending")
	if err != nil || stored == nil {
		t.Fatalf("reload restored user: %v", err)
	}
	if stored.ShareEnabled {
		t.Error("the first blank save must not enable a share whose protection is owed")
	}
	if stored.ShareToken != nil && *stored.ShareToken != "" {
		t.Error("the first blank save must not issue a link")
	}
	if !listUserShare(t, h, "uipending").ShareProtectionPending {
		t.Error("the requirement must survive a refused save")
	}

	// Control: the same dialog with a password publishes a protected link.
	setPassword := openShareRowScenario + `
toggle('shareEnabled', true);
type('sharePassword', 'FreshPendingPass123!');
await w.saveShareSetup();
await until(() => !doc.getElementById('shareUserModal').classList.contains('active'), 'share modal to close');
`
	runUsersShareScenario(t, h, "uipending", setPassword)

	stored, err = db.GetUser(ctx, "ui-pending")
	if err != nil || stored == nil {
		t.Fatalf("reload after protected save: %v", err)
	}
	if !stored.ShareEnabled || listUserShare(t, h, "uipending").ShareProtectionPending {
		t.Error("a supplied password must enable the share and clear the requirement")
	}
	if !shareVerifierMatches(stored.SharePasswordHash, "FreshPendingPass123!") {
		t.Error("the supplied password was not stored")
	}
	if stored.ShareToken == nil || *stored.ShareToken == "" {
		t.Fatal("the protected save must issue a token")
	}
	if w := shareCall(h, http.MethodGet, "/api/share/"+*stored.ShareToken+"/connections"); w.Code != http.StatusUnauthorized {
		t.Errorf("protected list without a share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
}
