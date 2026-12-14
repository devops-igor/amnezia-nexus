package web

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
)

// saveOutcomeLocaleKeys are the existing labels the config editor reuses when
// a resolved save is not shown to be applied: a definite non-applied result
// uses the error label and an unverified result uses the warning label, with
// the specific outcome and reason carried by the server detail text. The
// bundles add no save-outcome keys, so each reused key is pinned directly:
// it must exist, carry text, and not repeat the ordinary success label.
var saveOutcomeLocaleKeys = []string{
	"error",
	"vpn_fwd_warning",
}

func TestConfigSaveOutcomeMessagesExistInEveryLocale(t *testing.T) {
	transFS, err := GetTranslationsSubFS()
	if err != nil {
		t.Fatalf("GetTranslationsSubFS failed: %v", err)
	}
	seen := make(map[string]map[string]string, len(requiredLocales))
	for _, locale := range requiredLocales {
		data, err := fs.ReadFile(transFS, locale+".json")
		if err != nil {
			t.Fatalf("read %s.json: %v", locale, err)
		}
		var dict map[string]string
		if err := json.Unmarshal(data, &dict); err != nil {
			t.Fatalf("%s.json is not valid JSON: %v", locale, err)
		}
		seen[locale] = dict
	}
	for _, key := range saveOutcomeLocaleKeys {
		for _, locale := range requiredLocales {
			value, ok := seen[locale][key]
			if !ok || strings.TrimSpace(value) == "" {
				t.Fatalf("%s.json is missing a non-empty %q", locale, key)
			}
			if value == seen[locale]["success"] {
				t.Fatalf("%s.json reuses the success label for %q", locale, key)
			}
		}
		if seen["en"][saveOutcomeLocaleKeys[0]] == seen["en"][saveOutcomeLocaleKeys[1]] {
			t.Fatalf("the error and warning labels are identical in en.json")
		}
	}
}

func requireJSDOMForSaveOutcome(t *testing.T) string {
	t.Helper()
	nodePath, err := findNodeBinary()
	if err != nil {
		t.Fatalf("node is required to exercise the shipped config editor: %v", err)
	}
	out, err := execNodeScript(nodePath, jsdomBootstrapSnippet+`console.log("JSDOM_READY");`)
	if err != nil {
		t.Fatalf("jsdom is required to exercise the shipped config editor: %v\nOutput:\n%s", err, string(out))
	}
	if strings.Contains(string(out), "JSDOM_NOT_AVAILABLE") {
		t.Fatalf("jsdom is required to exercise the shipped config editor (set NODE_PATH): %s", string(out))
	}
	return nodePath
}

// TestConfigEditorDoesNotPresentNonAppliedSaveAsSuccessful drives the shipped
// modal markup and server_actions.js with resolved (2xx) save answers. Only an
// explicit applied outcome may toast success and close the modal; not_applied,
// unknown and the unread-acknowledgement status must keep the modal open with a
// non-success toast, even though the request resolved. Applied carries the
// verified detail in its toast; non-Telemt protocol answers keep the legacy
// success behaviour.
func TestConfigEditorDoesNotPresentNonAppliedSaveAsSuccessful(t *testing.T) {
	nodePath := requireJSDOMForSaveOutcome(t)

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
	actionsBytes, err := fs.ReadFile(staticFS, "js/server_actions.js")
	if err != nil {
		t.Fatalf("failed to read js/server_actions.js: %v", err)
	}

	modalJSON, err := json.Marshal(modalMarkup)
	if err != nil {
		t.Fatalf("json.Marshal modal markup failed: %v", err)
	}
	actionsJSON, err := json.Marshal(string(actionsBytes))
	if err != nil {
		t.Fatalf("json.Marshal server_actions.js failed: %v", err)
	}

	var sb strings.Builder
	sb.WriteString(jsdomBootstrapSnippet)
	sb.WriteString("\nconst modalRaw = " + string(modalJSON) + ";\n")
	sb.WriteString("const actionsJs = " + string(actionsJSON) + ";\n")
	sb.WriteString(`
const modalHtml = modalRaw
    .replace(/\{\{\s*_\s+"([^"]+)"\s*\}\}/g, 'T:$1')
    .replace(/\{\{[^}]*\}\}/g, '');
const docHtml = '<!DOCTYPE html><html><body>' + modalHtml + '<script>' + actionsJs + '</script></body></html>';

const toasts = [];
const closed = [];
const saves = [];
let currentResponse = { status: 'ok' };
const dom = new JSDOM(docHtml, {
    runScripts: 'dangerously',
    pretendToBeVisual: true,
    url: 'https://nexus.invalid/servers/42',
    beforeParse(w) {
        w.SERVER_ID = 42;
        w._ = (k) => 'T:' + k;
        w.UI = {
            toast: (message, type) => { toasts.push({ message: String(message), type: type }); },
            confirm: async () => true,
            copy: async () => true,
            downloadFile: () => {},
        };
        w.openModal = () => {};
        w.closeModal = (id) => { closed.push(id); };
        w.API = {
            get: async () => ({}),
            post: async (url, body) => {
                if (url.endsWith('/server_config/save')) {
                    saves.push(body);
                    return currentResponse;
                }
                return { status: 'ok', config: "PROXY_PORT='443'\n" };
            },
        };
    },
});
const w = dom.window;
const d = w.document;

const scenarios = [
    {
        name: 'not_applied',
        proto: 'telemt',
        response: { status: 'ok', outcome: 'not_applied', reason: 'no listener on intended MTProto listener *:8443; the settings file was written' },
        wantType: 'error',
        wantText: 'T:error',
        wantDetail: 'no listener on intended MTProto listener *:8443',
        wantClosed: false,
    },
    {
        name: 'unknown_outcome',
        proto: 'telemt',
        response: { status: 'ok', outcome: 'unknown', reason: 'verification timed out while reading mtproxyl status --json; the settings file was written' },
        wantType: 'warning',
        wantText: 'T:vpn_fwd_warning',
        wantDetail: 'verification timed out',
        wantClosed: false,
    },
    {
        name: 'unread_acknowledgement_status',
        proto: 'telemt',
        response: { status: 'unknown', code: 'config_save_outcome_unknown', message: 'the save may have been written; read the configuration back before saving again' },
        wantType: 'warning',
        wantText: 'T:vpn_fwd_warning',
        wantDetail: 'the save may have been written',
        wantClosed: false,
    },
    {
        name: 'applied',
        proto: 'telemt',
        response: { status: 'ok', outcome: 'applied', reason: 'confirmed MTProto listener on *:443 with process mtproxyl-telemt' },
        wantType: 'success',
        wantText: 'T:success',
        wantDetail: 'confirmed MTProto listener on *:443 with process mtproxyl-telemt',
        wantClosed: true,
    },
    {
        name: 'telemt_answer_without_outcome',
        proto: 'telemt',
        response: { status: 'ok' },
        wantType: 'warning',
        wantText: 'T:vpn_fwd_warning',
        wantDetail: 'unverified',
        wantClosed: false,
    },
    {
        name: 'legacy_protocol_answer',
        proto: 'vless',
        response: { status: 'ok' },
        wantType: 'success',
        wantText: 'T:success',
        wantDetail: '',
        wantClosed: true,
    },
];

(async () => {
    const button = d.getElementById('saveServerConfigBtn');
    for (const scenario of scenarios) {
        currentResponse = scenario.response;
        await w.showServerConfig(scenario.proto);
        toasts.length = 0;
        closed.length = 0;
        saves.length = 0;

        await w.saveServerConfig();

        assert.strictEqual(saves.length, 1, scenario.name + ': the save must post once');
        assert.strictEqual(toasts.length, 1, scenario.name + ': expected one toast, got ' + JSON.stringify(toasts));
        const toast = toasts[0];
        assert.strictEqual(toast.type, scenario.wantType, scenario.name + ': toast type');
        assert(toast.message.indexOf(scenario.wantText) !== -1, scenario.name + ': toast must carry ' + scenario.wantText + ', got ' + toast.message);
        if (scenario.wantType !== 'success') {
            assert(toast.message.indexOf('T:success') === -1, scenario.name + ': a non-applied save must never show the success toast');
        }
        if (scenario.wantDetail) {
            assert(toast.message.indexOf(scenario.wantDetail) !== -1, scenario.name + ': toast must carry the server reason');
        }
        if (scenario.wantClosed) {
            assert(closed.length === 1 && closed[0] === 'serverConfigModal', scenario.name + ': applied save must close the modal');
        } else {
            assert.strictEqual(closed.length, 0, scenario.name + ': non-applied save must keep the modal open');
        }
        assert.strictEqual(button.disabled, false, scenario.name + ': save button must be re-enabled');
        assert.strictEqual(button.textContent, 'T:save', scenario.name + ': save button label must be restored');
    }
    console.log('SAVE_OUTCOME_UI_SUCCESS');
    process.exit(0);
})().catch((err) => {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`)

	out, err := execNodeScript(nodePath, sb.String())
	if err != nil {
		t.Fatalf("JSDOM execution failed: %v\nOutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "SAVE_OUTCOME_UI_SUCCESS") {
		t.Fatalf("save outcome UI test did not report success. Output:\n%s", string(out))
	}
}

// TestConfigEditorUnreadAndUnknownSaveReplies drives the shipped api.js adapter
// and server_actions.js together in JSDOM against a fetch stub. A truncated
// 200 body must not toast success or discard the editor draft, and the unknown
// outcome branch must keep its own warning text (removing that branch falls
// through to the unread fallback and changes the message).
func TestConfigEditorUnreadAndUnknownSaveReplies(t *testing.T) {
	nodePath := requireJSDOMForSaveOutcome(t)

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

	modalJSON, _ := json.Marshal(modalMarkup)
	apiJSON, _ := json.Marshal(string(apiBytes))
	actionsJSON, _ := json.Marshal(string(actionsBytes))

	var sb strings.Builder
	sb.WriteString(jsdomBootstrapSnippet)
	sb.WriteString("\nconst modalRaw = " + string(modalJSON) + ";\n")
	sb.WriteString("const apiJs = " + string(apiJSON) + ";\n")
	sb.WriteString("const actionsJs = " + string(actionsJSON) + ";\n")
	sb.WriteString(`
const modalHtml = modalRaw
    .replace(/\{\{\s*_\s+"([^"]+)"\s*\}\}/g, 'T:$1')
    .replace(/\{\{[^}]*\}\}/g, '');
const docHtml = '<!DOCTYPE html><html><body>' + modalHtml
    + '<script>' + apiJs + '</script>'
    + '<script>' + actionsJs + '</script></body></html>';

const toasts = [];
const closed = [];
const saves = [];
let currentSaveBody = '';
const jsonReply = (status, body) => ({
    status,
    ok: status >= 200 && status < 300,
    headers: { get: () => 'application/json' },
    json: async () => JSON.parse(body),
    text: async () => body,
    clone: () => jsonReply(status, body),
});
const dom = new JSDOM(docHtml, {
    runScripts: 'dangerously',
    pretendToBeVisual: true,
    url: 'https://nexus.invalid/servers/42',
    beforeParse(w) {
        w.SERVER_ID = 42;
        w._ = (k) => 'T:' + k;
        w.UI = {
            toast: (message, type) => { toasts.push({ message: String(message), type: type }); },
            confirm: async () => true,
            copy: async () => true,
            downloadFile: () => {},
        };
        w.openModal = () => {};
        w.closeModal = (id) => { closed.push(id); };
        w.fetch = async (url, opts) => {
            if (String(url).endsWith('/server_config/save')) {
                saves.push(JSON.parse(opts.body));
                return jsonReply(200, currentSaveBody);
            }
            return jsonReply(200, JSON.stringify({ status: 'ok', config: "PROXY_PORT='443'\n" }));
        };
    },
});
const w = dom.window;
const d = w.document;

const scenarios = [
    {
        name: 'unread_2xx',
        proto: 'telemt',
        body: '{"status":"ok",',
        draft: "PROXY_PORT='8443'\n",
        wantType: 'warning',
        wantClosed: false,
        wantContains: ['T:vpn_fwd_warning', 'unverified', 'read the configuration back'],
    },
    {
        name: 'unknown_reply',
        proto: 'telemt',
        body: JSON.stringify({ status: 'ok', outcome: 'unknown', reason: 'verification timed out while reading mtproxyl status --json' }),
        draft: "PROXY_PORT='9443'\n",
        wantType: 'warning',
        wantClosed: false,
        wantExact: "T:vpn_fwd_warning: verification timed out while reading mtproxyl status --json",
    },
    {
        name: 'applied_reply',
        proto: 'telemt',
        body: JSON.stringify({ status: 'ok', outcome: 'applied', reason: 'confirmed MTProto listener on *:443 with process mtproxyl-telemt' }),
        draft: "PROXY_PORT='443'\n",
        wantType: 'success',
        wantClosed: true,
        wantContains: ['confirmed MTProto listener on *:443 with process mtproxyl-telemt'],
    },
    {
        name: 'legacy_vless',
        proto: 'vless',
        body: JSON.stringify({ status: 'ok' }),
        draft: "client-test",
        wantType: 'success',
        wantClosed: true,
    },
];

(async () => {
    const button = d.getElementById('saveServerConfigBtn');
    for (const scenario of scenarios) {
        currentSaveBody = scenario.body;
        await w.showServerConfig(scenario.proto);
        const textarea = d.getElementById('serverConfigText');
        textarea.value = scenario.draft;
        const protoField = d.getElementById('serverConfigProto');
        toasts.length = 0;
        closed.length = 0;
        saves.length = 0;

        await w.saveServerConfig();

        assert.strictEqual(saves.length, 1, scenario.name + ': the save must post once');
        assert.strictEqual(saves[0].protocol, scenario.proto, scenario.name + ': posted protocol');
        assert.strictEqual(toasts.length, 1, scenario.name + ': expected one toast, got ' + JSON.stringify(toasts));
        const toast = toasts[0];
        assert.strictEqual(toast.type, scenario.wantType, scenario.name + ': toast type, got ' + toast.message);
        if (scenario.wantExact) {
            assert.strictEqual(toast.message, scenario.wantExact, scenario.name + ': unknown branch message');
        }
        for (const needle of (scenario.wantContains || [])) {
            assert(toast.message.indexOf(needle) !== -1, scenario.name + ': toast must contain ' + needle + ', got ' + toast.message);
        }
        if (scenario.wantType !== 'success') {
            assert(toast.message.indexOf('T:success') === -1, scenario.name + ': must never show the success toast');
            assert.strictEqual(textarea.value, scenario.draft, scenario.name + ': editor must keep the operator text');
            assert.strictEqual(protoField.value, scenario.proto, scenario.name + ': editor protocol must be kept');
        }
        if (scenario.wantClosed) {
            assert(closed.length === 1 && closed[0] === 'serverConfigModal', scenario.name + ': applied save must close the modal');
        } else {
            assert.strictEqual(closed.length, 0, scenario.name + ': non-applied save must keep the modal open');
        }
        assert.strictEqual(button.disabled, false, scenario.name + ': save button must be re-enabled');
    }
    console.log('UNREAD_OUTCOME_UI_SUCCESS');
    process.exit(0);
})().catch((err) => {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`)

	out, err := execNodeScript(nodePath, sb.String())
	if err != nil {
		t.Fatalf("JSDOM execution failed: %v\nOutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "UNREAD_OUTCOME_UI_SUCCESS") {
		t.Fatalf("unread outcome UI test did not report success. Output:\n%s", string(out))
	}
}
