package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/web"
)

// restoreHarnessServer exposes the real Settings page handlers and the restore
// endpoint its card posts to, with an administrator session on every request.
func restoreHarnessServer(t *testing.T, h *Handlers) *httptest.Server {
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
	r.Get("/api/settings", h.GetSettingsHandler)
	r.Post("/api/settings/backup/restore", h.RestoreBackupHandler)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

// runRestoreScenario drives the shipped Settings restore controller in JSDOM
// against the real handler and returns the node output. The archive travels in
// the harness configuration; the scenario receives it as CFG.archive.
func runRestoreScenario(t *testing.T, h *Handlers, archive []byte, scenario string) string {
	t.Helper()
	node := gigahostOrderStatusNode(t)
	page := renderSettingsPageFor(t, h, models.RoleAdmin)
	srv := restoreHarnessServer(t, h)

	enRaw, err := web.TranslationsFS.ReadFile("translations/en.json")
	if err != nil {
		t.Fatalf("read en dictionary: %v", err)
	}
	var dict map[string]string
	if err := json.Unmarshal(enRaw, &dict); err != nil {
		t.Fatalf("decode en dictionary: %v", err)
	}
	var scripts []map[string]string
	for _, s := range settingsPageScripts(t, page) {
		scripts = append(scripts, map[string]string{"path": s[0], "source": s[1]})
	}
	cfg, err := json.Marshal(map[string]any{
		"page": page, "base": srv.URL, "dict": dict, "scripts": scripts,
		"path": "/settings", "archive": string(archive),
	})
	if err != nil {
		t.Fatalf("encode harness config: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "harness.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatalf("write harness config: %v", err)
	}

	script := gigahostOrderStatusJSDOMBootstrap +
		"\nconst CFG = JSON.parse(fs.readFileSync(process.env.RESTORE_HARNESS_CFG, 'utf8'));\n" +
		settingsHarnessHead +
		restoreTransportHead +
		"\n(async () => {\nawait ready;\n" + scenario +
		"\nconsole.log('RESTORE_SCENARIO_OK');\nw.close();\nprocess.exit(0);\n})().catch(err => { console.error(err && err.stack || err); process.exit(1); });\n"

	cmd := exec.Command(node)
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append(os.Environ(), "RESTORE_HARNESS_CFG="+cfgPath)
	out, combinedErr := cmd.CombinedOutput()
	if strings.Contains(string(out), "JSDOM_NOT_AVAILABLE") {
		t.Skip("jsdom is not available in this Node environment")
	}
	if combinedErr != nil || !strings.Contains(string(out), "RESTORE_SCENARIO_OK") {
		t.Fatalf("restore scenario failed: %v\n%s", combinedErr, out)
	}
	return string(out)
}

// restoreTransportHead converts a multipart body the page built from JSDOM's
// FormData/File into Node's own implementations before it reaches fetch: JSDOM's
// classes are not undici's, and sending them directly makes the server see a body
// it cannot parse. The page's request shape is untouched.
const restoreTransportHead = `
const nodeFetch = w.fetch;
w.fetch = async (u, o) => {
  if (o && o.body && typeof o.body.entries === 'function') {
    const fd = new FormData();
    for (const [k, v] of o.body.entries()) {
      if (typeof v === 'string') { fd.append(k, v); continue; }
      const bytes = typeof v.arrayBuffer === 'function' ? await v.arrayBuffer() : Buffer.from(String(v));
      fd.append(k, new Blob([bytes], {type: (v && v.type) || 'application/octet-stream'}), (v && v.name) || 'file');
    }
    o = Object.assign({}, o, {body: fd});
  }
  return nodeFetch(u, o);
};
`

// expectedRestoreWarning renders the shipped disabled-share warning for count
// links, read from the same dictionary the page loads so the assertion cannot
// drift from the message the operator actually sees.
func expectedRestoreWarning(t *testing.T, count int) string {
	t.Helper()
	raw, err := web.TranslationsFS.ReadFile("translations/en.json")
	if err != nil {
		t.Fatalf("read en dictionary: %v", err)
	}
	var dict map[string]string
	if err := json.Unmarshal(raw, &dict); err != nil {
		t.Fatalf("decode en dictionary: %v", err)
	}
	format := dict["restore_shares_disabled"]
	if format == "" {
		t.Fatal("the dictionary has no restore_shares_disabled message")
	}
	return strings.ReplaceAll(format, "{count}", strconv.Itoa(count))
}

// restoreToastFromOutput extracts the toast the scenario printed.
func restoreToastFromOutput(t *testing.T, out string) (message, kind string) {
	t.Helper()
	const marker = "RESTORE_TOAST="
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, marker) {
			continue
		}
		var toast struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, marker)), &toast); err != nil {
			t.Fatalf("decode restore toast %q: %v", line, err)
		}
		return toast.Message, toast.Type
	}
	t.Fatalf("scenario printed no %q line:\n%s", marker, out)
	return "", ""
}

// TestRestoreNoticeShowsDisabledShareCount is the AUD-340-03 regression: a
// restore that wrote off share links must tell the operator how many and what to
// do, through the shipped Settings controller, without echoing any value.
func TestRestoreNoticeShowsDisabledShareCount(t *testing.T) {
	h, _, _ := setupTestHandlers(t)

	archive, err := json.Marshal(models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{
			{
				"id": "notice-protected", "username": "noticeprotected", "role": "user",
				"enabled": true, "share_enabled": true, "share_password_protected": true,
				"share_token": "notice-archived-token",
			},
			{
				"id": "notice-second", "username": "noticesecond", "role": "user",
				"enabled": true, "share_enabled": true, "share_password_protected": true,
			},
		},
	})
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}

	scenario := `
const input = doc.getElementById('backupFile');
if (!input) throw new Error('the rendered Settings page has no restore file input');
if (typeof w.handleRestore !== 'function') throw new Error('the Settings controller exposes no handleRestore');
const file = new w.File([CFG.archive], 'backup.json', {type: 'application/json'});
Object.defineProperty(input, 'files', {value: [file], configurable: true});
const running = w.handleRestore({target: input});
await until(() => doc.getElementById('nexusConfirmModal').classList.contains('active'), 'restore confirm dialog');
doc.getElementById('nexusConfirmOkBtn').click();
await running;
await until(() => toasts.length > 0, 'restore toast');
console.log('RESTORE_TOAST=' + JSON.stringify(toasts[toasts.length - 1]));
assert.strictEqual(toasts.length, 1, 'one toast for one restore');
`
	out := runRestoreScenario(t, h, archive, scenario)
	message, kind := restoreToastFromOutput(t, out)

	want := expectedRestoreWarning(t, 2)
	if message != want {
		t.Errorf("restore notice = %q, want %q", message, want)
	}
	if kind != "warning" {
		t.Errorf("restore notice type = %q, want warning", kind)
	}
	for _, leaked := range []string{"notice-archived-token", "$2a$"} {
		if strings.Contains(message, leaked) {
			t.Errorf("restore notice leaked %q", leaked)
		}
	}
	if !strings.Contains(message, "re-enable") && !strings.Contains(message, "Re-enable") {
		t.Error("restore notice does not tell the operator to re-enable the links")
	}
}

// TestRestoreNoticeCleanSuccessWhenNothingDisabled is the zero-count control: the
// ordinary successful restore keeps reading as plain success.
func TestRestoreNoticeCleanSuccessWhenNothingDisabled(t *testing.T) {
	h, _, _ := setupTestHandlers(t)

	archive, err := json.Marshal(models.BackupData{
		FormatVersion: BackupFormatVersion,
		Users: []map[string]any{{
			"id": "notice-passwordless", "username": "noticepasswordless", "role": "user",
			"enabled": true, "share_enabled": true, "share_password_protected": false,
			"share_token": "notice-passwordless-token",
		}},
	})
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}

	scenario := `
const input = doc.getElementById('backupFile');
const file = new w.File([CFG.archive], 'backup.json', {type: 'application/json'});
Object.defineProperty(input, 'files', {value: [file], configurable: true});
const running = w.handleRestore({target: input});
await until(() => doc.getElementById('nexusConfirmModal').classList.contains('active'), 'restore confirm dialog');
doc.getElementById('nexusConfirmOkBtn').click();
await running;
await until(() => toasts.length > 0, 'restore toast');
console.log('RESTORE_TOAST=' + JSON.stringify(toasts[toasts.length - 1]));
`
	out := runRestoreScenario(t, h, archive, scenario)
	message, kind := restoreToastFromOutput(t, out)

	if message != "Restore successful! Restarting..." {
		t.Errorf("zero-count restore notice = %q, want the plain success message", message)
	}
	if kind != "success" {
		t.Errorf("zero-count restore notice type = %q, want success", kind)
	}
}

// TestRestoreNoticeWarnsForPreIndicatorTokenlessArchive is the AUD-340-03
// regression through the shipped Settings controller: an archive written before
// the indicator existed enables a share and carries no token (the redacted v2
// shape). The operator must still be told the link has to be reissued.
func TestRestoreNoticeWarnsForPreIndicatorTokenlessArchive(t *testing.T) {
	h, _, _ := setupTestHandlers(t)

	archive, err := json.Marshal(models.BackupData{
		FormatVersion: 2,
		Users: []map[string]any{{
			"id": "notice-v2", "username": "noticev2", "role": "user",
			"enabled": true, "share_enabled": true,
		}},
	})
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}

	scenario := `
const input = doc.getElementById('backupFile');
const file = new w.File([CFG.archive], 'backup.json', {type: 'application/json'});
Object.defineProperty(input, 'files', {value: [file], configurable: true});
const running = w.handleRestore({target: input});
await until(() => doc.getElementById('nexusConfirmModal').classList.contains('active'), 'restore confirm dialog');
doc.getElementById('nexusConfirmOkBtn').click();
await running;
await until(() => toasts.length > 0, 'restore toast');
console.log('RESTORE_TOAST=' + JSON.stringify(toasts[toasts.length - 1]));
`
	out := runRestoreScenario(t, h, archive, scenario)
	message, kind := restoreToastFromOutput(t, out)

	want := expectedRestoreWarning(t, 1)
	if message != want {
		t.Errorf("pre-indicator restore notice = %q, want %q", message, want)
	}
	if kind != "warning" {
		t.Errorf("pre-indicator restore notice type = %q, want warning", kind)
	}
}

// restoreScenario drives the shipped Settings restore card and prints the toast.
const restoreScenario = `
const input = doc.getElementById('backupFile');
const file = new w.File([CFG.archive], 'backup.json', {type: 'application/json'});
Object.defineProperty(input, 'files', {value: [file], configurable: true});
const running = w.handleRestore({target: input});
await until(() => doc.getElementById('nexusConfirmModal').classList.contains('active'), 'restore confirm dialog');
doc.getElementById('nexusConfirmOkBtn').click();
await running;
await until(() => toasts.length > 0, 'restore toast');
console.log('RESTORE_TOAST=' + JSON.stringify(toasts[toasts.length - 1]));
`

// TestOrdinaryPasswordlessExportWarnsOnRestore is the AUD-340-03 regression the
// review asked for: a backup taken from this exporter describes an intentionally
// passwordless enabled share as enabled and unprotected and carries no token.
// Restoring that unmodified file into a fresh panel disables the share, so the
// operator must be told instead of seeing plain success.
func TestOrdinaryPasswordlessExportWarnsOnRestore(t *testing.T) {
	src, _, _ := setupTestHandlers(t)
	ctx := context.Background()

	const distributedLink = "distributed-passwordless-link"
	token := distributedLink
	seedShareUser(t, src, "pwless-export", "pwlessexport", nil, &token, true)

	archive := backupDownload(t, src)
	if strings.Contains(string(archive), distributedLink) {
		t.Fatal("the ordinary export carried the share token")
	}
	var exported models.BackupData
	if err := json.Unmarshal(archive, &exported); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(exported.Users) == 0 {
		t.Fatal("the export carried no users")
	}
	entry := exported.Users[0]
	if enabled, _ := entry["share_enabled"].(bool); !enabled {
		t.Fatalf("the exported entry = %#v, want an enabled share", entry)
	}
	if protected, _ := entry["share_password_protected"].(bool); protected {
		t.Fatalf("the exported entry = %#v, want an unprotected share", entry)
	}

	// The API half: a fresh database restores the unmodified file and counts it.
	api, apiDB, _ := setupTestHandlers(t)
	counts := restoreArchive(t, api, exported)
	if got := counts["shares_disabled_no_password"]; got != 1 {
		t.Errorf("shares_disabled_no_password = %d, want 1", got)
	}
	restored, err := apiDB.GetUserByUsername(ctx, "pwlessexport")
	if err != nil || restored == nil {
		t.Fatalf("restored user not found: %v", err)
	}
	if restored.ShareEnabled {
		t.Error("the disabled share must stay disabled")
	}
	if restored.ShareToken != nil && *restored.ShareToken != "" {
		t.Error("the disabled share must carry no token")
	}

	// The shipped controller half: a second fresh database, the same bytes.
	ui, uiDB, _ := setupTestHandlers(t)
	out := runRestoreScenario(t, ui, archive, restoreScenario)
	message, kind := restoreToastFromOutput(t, out)
	if want := expectedRestoreWarning(t, 1); message != want {
		t.Errorf("restore notice = %q, want %q", message, want)
	}
	if kind != "warning" {
		t.Errorf("restore notice type = %q, want warning", kind)
	}
	uiUser, err := uiDB.GetUserByUsername(ctx, "pwlessexport")
	if err != nil || uiUser == nil {
		t.Fatalf("UI-restored user not found: %v", err)
	}
	if uiUser.ShareEnabled {
		t.Error("the UI restore must leave the share disabled")
	}
}

// TestOrdinaryExportWithNothingToDisableShowsPlainSuccess is the zero-count
// control on real export bytes: when the restore takes nothing away, the card
// still reads as plain success.
func TestOrdinaryExportWithNothingToDisableShowsPlainSuccess(t *testing.T) {
	src, _, _ := setupTestHandlers(t)
	seedShareUser(t, src, "off-share", "offshare", nil, nil, false)

	archive := backupDownload(t, src)

	dst, dstDB, _ := setupTestHandlers(t)
	out := runRestoreScenario(t, dst, archive, restoreScenario)
	message, kind := restoreToastFromOutput(t, out)
	if message != "Restore successful! Restarting..." {
		t.Errorf("zero-count restore notice = %q, want the plain success message", message)
	}
	if kind != "success" {
		t.Errorf("zero-count restore notice type = %q, want success", kind)
	}
	restored, err := dstDB.GetUserByUsername(context.Background(), "offshare")
	if err != nil || restored == nil {
		t.Fatalf("restored user not found: %v", err)
	}
	if restored.ShareEnabled {
		t.Error("a share the archive reported as off must stay off")
	}
}
