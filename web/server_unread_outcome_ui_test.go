package web

// Regression coverage for the browser side of an unread remote outcome.
//
// A mutating request whose acknowledgement was never read answers HTTP 202 with
// status "unknown". The shared API client resolves, because 202 is a successful
// HTTP status, so each action has to look at the answer itself: a save must warn
// and leave the editor open with the administrator's text, a reboot must warn
// instead of claiming the server is rebooting, and the confirmed success and
// failure paths must stay byte-for-byte what they were.
//
// These tests load the shipped API client and the shipped server controller so
// the 202 resolves exactly as it does in the panel, rather than stubbing the
// resolution away.

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
)

// serverOutcomeSources locates the shipped files the browser runs for both
// actions. Each is JSON-encoded so it can be embedded in the Node script.
func serverOutcomeSources(t *testing.T) (modalJSON, apiJSON, actionsJSON string) {
	t.Helper()

	templatesFS, err := GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("GetTemplatesSubFS failed: %v", err)
	}
	serverBytes, err := fs.ReadFile(templatesFS, "server.html")
	if err != nil {
		t.Fatalf("failed to read server.html: %v", err)
	}
	modalMarkup := serverConfigModalMarkup(t, string(serverBytes))

	staticFS, err := GetStaticSubFS()
	if err != nil {
		t.Fatalf("GetStaticSubFS failed: %v", err)
	}
	apiBytes, err := fs.ReadFile(staticFS, "js/api.js")
	if err != nil {
		t.Fatalf("failed to read js/api.js: %v", err)
	}
	actionsBytes, err := fs.ReadFile(staticFS, "js/server_actions.js")
	if err != nil {
		t.Fatalf("failed to read js/server_actions.js: %v", err)
	}

	encode := func(name string, value string) string {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("json.Marshal %s failed: %v", name, err)
		}
		return string(encoded)
	}
	return encode("modal markup", modalMarkup),
		encode("api.js", string(apiBytes)),
		encode("server_actions.js", string(actionsBytes))
}

const serverOutcomeHarnessJS = `
function outcomeResponse(status, body) {
    return {
        ok: status >= 200 && status < 300,
        status: status,
        statusText: '',
        headers: {
            get: function(name) {
                return String(name).toLowerCase() === 'content-type' ? 'application/json' : '';
            },
        },
        clone: function() { return outcomeResponse(status, body); },
        json: async function() { return body; },
        text: async function() { return JSON.stringify(body); },
    };
}

const toasts = [];
const closed = [];
let pending = function() { throw new Error('no response configured'); };

const modalHtml = modalRaw
    .replace(/\{\{\s*_\s+"([^"]+)"\s*\}\}/g, 'T:$1')
    .replace(/\{\{[^}]*\}\}/g, '');
assert(!modalHtml.includes('{{'), 'every template directive in the config modal must be resolved');
assert(modalHtml.includes('id="serverConfigText"'), 'the fixture must drive the shipped config textarea');
assert(modalHtml.includes('id="serverConfigProto"'), 'the fixture must drive the shipped protocol field');

const docHtml = '<!DOCTYPE html><html><body>' + modalHtml +
    '<script>' + apiJs + '</script><script>' + actionsJs + '</script></body></html>';

const dom = new JSDOM(docHtml, {
    runScripts: 'dangerously',
    pretendToBeVisual: true,
    url: 'https://nexus.invalid/servers/42',
    beforeParse(w) {
        w.SERVER_ID = 42;
        w._ = function(k) { return 'T:' + k; };
        w.UI = {
            toast: function(message, type) { toasts.push({ message: message, type: type }); },
            confirm: async function() { return true; },
            copy: async function() { return true; },
            downloadFile: function() {},
        };
        w.openModal = function() {};
        w.closeModal = function(id) { closed.push(id); };
        w.fetch = async function() { return pending(); };
    },
});

const w = dom.window;
const d = w.document;

function hasToast(type, message) {
    return toasts.some(function(t) { return t.type === type && t.message === message; });
}
`

// runServerOutcomeScript executes the shipped controller against a scripted
// response and requires the expected success marker.
func runServerOutcomeScript(t *testing.T, modalJSON, apiJSON, actionsJSON, body, marker string) {
	t.Helper()
	nodePath := requireJSDOMForEditorRoundTrip(t)
	script := jsdomBootstrapSnippet +
		"\nconst modalRaw = " + modalJSON + ";\n" +
		"const apiJs = " + apiJSON + ";\n" +
		"const actionsJs = " + actionsJSON + ";\n" +
		serverOutcomeHarnessJS + body

	out, err := execNodeScript(nodePath, script)
	if err != nil {
		t.Fatalf("JSDOM execution failed: %v\nOutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), marker) {
		t.Fatalf("script did not report %s. Output:\n%s", marker, string(out))
	}
}

func TestSaveServerConfigUnknownOutcomeWarnsAndKeepsEditor(t *testing.T) {
	modalJSON, apiJSON, actionsJSON := serverOutcomeSources(t)

	runServerOutcomeScript(t, modalJSON, apiJSON, actionsJSON, `
(async () => {
    const textarea = d.getElementById('serverConfigText');
    const protoField = d.getElementById('serverConfigProto');
    const saveBtn = d.getElementById('saveServerConfigBtn');
    assert(textarea && protoField && saveBtn, 'the fixture must drive the shipped config editor');

    const typed = 'port = 443\noperator edit\n';
    function openEditor() {
        toasts.length = 0;
        closed.length = 0;
        protoField.value = 'telemt';
        textarea.value = typed;
    }

    // Unknown outcome: the backend answers 202 with status "unknown" and the
    // shipped API client resolves it. The action must warn, keep the editor
    // open and preserve what the administrator typed.
    openEditor();
    const saveUnknownDetail = 'The panel sent the configuration but read no answer from the server, so the file may or may not have been written. Read the configuration back before saving again.';
    pending = function() {
        return outcomeResponse(202, {
            status: 'unknown',
            code: 'config_save_outcome_unknown',
            message: saveUnknownDetail,
        });
    };
    await w.saveServerConfig();
    assert.strictEqual(closed.length, 0, 'unknown outcome must keep the configuration editor open');
    assert.strictEqual(textarea.value, typed, 'unknown outcome must preserve what the administrator typed');
    assert(hasToast('warning', 'T:vpn_fwd_warning: ' + saveUnknownDetail), 'unknown outcome must show the existing warning label with the read-back detail');
    assert(toasts.some(function(t) { return t.type === 'warning' && t.message.indexOf('Read the configuration back before saving again.') !== -1; }), 'the operator must be told to read the configuration back before retrying');
    assert.strictEqual(toasts.filter(function(t) { return t.type === 'success'; }).length, 0, 'unknown outcome must not show a success toast');
    assert.strictEqual(saveBtn.disabled, false, 'the save button must be usable again');

    // Success is unchanged for a raw save without applied-state verification:
    // Telemt success requires an explicit applied outcome (covered by the
    // save-outcome tests), so the legacy answer is exercised with vless.
    openEditor();
    protoField.value = 'vless';
    pending = function() { return outcomeResponse(200, { status: 'ok' }); };
    await w.saveServerConfig();
    assert(hasToast('success', 'T:success'), 'success must still show the success toast');
    assert(closed.includes('serverConfigModal'), 'success must still close the editor');
    assert.strictEqual(toasts.filter(function(t) { return t.type === 'warning'; }).length, 0, 'success must not warn');

    // A confirmed failure is unchanged: error toast, no warning, editor stays open.
    openEditor();
    pending = function() { return outcomeResponse(500, { detail: 'save failed' }); };
    await w.saveServerConfig();
    assert(hasToast('error', 'save failed'), 'failure must still report the server error');
    assert(hasToast('error', 'T:error: save failed'), 'failure must still report the localized error prefix');
    assert.strictEqual(toasts.filter(function(t) { return t.type === 'warning'; }).length, 0, 'a confirmed failure must not become a warning');
    assert.strictEqual(toasts.filter(function(t) { return t.type === 'success'; }).length, 0, 'a confirmed failure must not show success');
    assert.strictEqual(closed.length, 0, 'a confirmed failure must keep the editor open');
    assert.strictEqual(textarea.value, typed, 'a confirmed failure must preserve the typed content');

    console.log('UNREAD_SAVE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "UNREAD_SAVE_PASS")
}

func TestRebootServerUnknownOutcomeWarnsInsteadOfSuccess(t *testing.T) {
	modalJSON, apiJSON, actionsJSON := serverOutcomeSources(t)

	runServerOutcomeScript(t, modalJSON, apiJSON, actionsJSON, `
(async () => {
    // Unknown outcome: 202 with status "unknown" resolves through the shipped
    // API client and must warn with the existing label and the reachability
    // detail instead of claiming the server is rebooting.
    const rebootUnknownDetail = 'The panel sent the reboot command but read no answer from the server, so the server may be rebooting now. Check whether the server comes back before sending another reboot.';
    pending = function() {
        return outcomeResponse(202, {
            status: 'unknown',
            code: 'reboot_outcome_unknown',
            message: rebootUnknownDetail,
        });
    };
    await w.rebootServer();
    assert(hasToast('warning', 'T:vpn_fwd_warning: ' + rebootUnknownDetail), 'unknown outcome must show the existing warning label with the reachability detail');
    assert(toasts.some(function(t) { return t.type === 'warning' && t.message.indexOf('Check whether the server comes back before sending another reboot.') !== -1; }), 'the operator must be told to check reachability before retrying');
    assert.strictEqual(toasts.filter(function(t) { return t.type === 'success'; }).length, 0, 'unknown outcome must not show a success toast');

    // Success is unchanged.
    toasts.length = 0;
    pending = function() { return outcomeResponse(200, { status: 'ok' }); };
    await w.rebootServer();
    assert(hasToast('success', 'Server is rebooting'), 'success must still report the reboot');
    assert.strictEqual(toasts.filter(function(t) { return t.type === 'warning'; }).length, 0, 'success must not warn');

    // A confirmed failure is unchanged: error toast, no warning, no success.
    toasts.length = 0;
    pending = function() { return outcomeResponse(500, { detail: 'reboot failed' }); };
    await w.rebootServer();
    assert(hasToast('error', 'reboot failed'), 'failure must still report the server error');
    assert(hasToast('error', 'Error: reboot failed'), 'failure must still report the error prefix');
    assert.strictEqual(toasts.filter(function(t) { return t.type === 'warning'; }).length, 0, 'a confirmed failure must not become a warning');
    assert.strictEqual(toasts.filter(function(t) { return t.type === 'success'; }).length, 0, 'a confirmed failure must not show success');

    console.log('UNREAD_REBOOT_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "UNREAD_REBOOT_PASS")
}

// TestServerUnreadOutcomeLabelsExistInEveryLocale pins the existing warning
// label both unknown outcomes reuse in all five bundles. The repository's
// parity test compares locales to each other, so a copied label with an empty
// or success word passes it.
func TestServerUnreadOutcomeLabelsExistInEveryLocale(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)
	keys := []string{"vpn_fwd_warning"}
	adjacent := []string{"success", "error", "saving"}

	for _, key := range keys {
		for _, locale := range requiredLocales {
			value, ok := dictionaries[locale][key]
			if !ok {
				t.Errorf("%s.json is missing %q", locale, key)
				continue
			}
			if strings.TrimSpace(value) == "" {
				t.Errorf("%s.json has an empty value for %q", locale, key)
				continue
			}
			for _, otherKey := range append([]string{}, append(adjacent, keys...)...) {
				if otherKey == key {
					continue
				}
				if other := dictionaries[locale][otherKey]; other != "" && value == other {
					t.Errorf("%s.json renders %q as %q, the same word as %q", locale, key, value, otherKey)
				}
			}
		}
	}
}
