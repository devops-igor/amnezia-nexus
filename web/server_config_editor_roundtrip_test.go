package web

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
)

// editorRoundTripFixtures are documents the shipped editor is asked to carry.
// An HTML textarea cannot represent CR: its value getter rewrites CRLF and lone
// CR as LF, so the first three cannot be carried by the control and the last two
// can. The case names are used in the assertion messages.
var editorRoundTripFixtures = []struct {
	Name string `json:"name"`
	Text string `json:"text"`
}{
	{"crlf_terminated", "# one\r\n# two\r\n"},
	{"mixed_endings", "# one\r\n# two\n# three\r# four\r\n"},
	{"lone_cr", "# one\r# two\r"},
	{"lf_unchanged", "# one\n# two\n"},
	{"no_trailing_newline", "# one\r\n# two"},
}

// TestTelemtConfigEditorSubmitsTheBytesItWasGiven drives the shipped config
// modal markup and the shipped controller: a read that loads a document into the
// textarea and then saves it without an edit must submit exactly the bytes the
// server sent. A real edit must still be saved.
func TestTelemtConfigEditorSubmitsTheBytesItWasGiven(t *testing.T) {
	nodePath := requireJSDOMForEditorRoundTrip(t)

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

	fixturesJSON, err := json.Marshal(editorRoundTripFixtures)
	if err != nil {
		t.Fatalf("json.Marshal fixtures failed: %v", err)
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
	sb.WriteString("const fixtures = " + string(fixturesJSON) + ";\n")
	sb.WriteString(`
const modalHtml = modalRaw
    .replace(/\{\{\s*_\s+"([^"]+)"\s*\}\}/g, 'T:$1')
    .replace(/\{\{[^}]*\}\}/g, '');
assert(!modalHtml.includes('{{'), 'every template directive in the config modal must be resolved');
assert(modalHtml.includes('id="serverConfigText"'), 'the fixture must drive the shipped config textarea');
assert(modalHtml.includes('id="serverConfigProto"'), 'the fixture must drive the shipped protocol field');

const docHtml = '<!DOCTYPE html><html><body>' + modalHtml + '<script>' + actionsJs + '</script></body></html>';

let servedConfig = '';
const saves = [];
const reads = [];

const dom = new JSDOM(docHtml, {
    runScripts: 'dangerously',
    pretendToBeVisual: true,
    url: 'https://nexus.invalid/servers/42',
    beforeParse(w) {
        w.SERVER_ID = 42;
        w._ = (k) => 'T:' + k;
        w.UI = {
            toast: () => {},
            confirm: async () => true,
            copy: async () => true,
            downloadFile: () => {},
        };
        w.openModal = () => {};
        w.closeModal = () => {};
        w.API = {
            get: async () => ({}),
            post: async (url, body) => {
                if (url.endsWith('/server_config/save')) {
                    saves.push({
                        url,
                        protocol: body && body.protocol,
                        config: body && body.config,
                        // The wire form the shipped client produces for this
                        // body: API.post stringifies the object before fetch.
                        wire: JSON.stringify(body),
                    });
                    return { status: 'ok' };
                }
                reads.push({ url, protocol: body && body.protocol });
                return { status: 'ok', config: servedConfig };
            },
        };
    },
});

const w = dom.window;
const d = w.document;
// The form the textarea hands back for a document.
const lf = (text) => text.replace(/\r\n?/g, '\n');

(async () => {
    const textarea = d.getElementById('serverConfigText');
    assert(textarea, 'the config textarea must exist in the modal');
    const protoField = d.getElementById('serverConfigProto');

    // 1. An unedited Save submits exactly what the server sent, for the documents
    //    the textarea cannot carry and for the one it can.
    for (const fixture of fixtures) {
        servedConfig = fixture.text;
        saves.length = 0;
        reads.length = 0;
        await w.showServerConfig('telemt');
        assert.strictEqual(reads.length, 1, fixture.name + ': the editor must read once');
        assert.strictEqual(protoField.value, 'telemt', fixture.name + ': the editor must remember the protocol it read');
        // Precondition, not the assertion under test: this is the loss the fix has
        // to close, so a fixture that the control could carry would prove nothing.
        assert.strictEqual(textarea.value, lf(fixture.text), fixture.name + ': the textarea must show the LF form of the document');
        await w.saveServerConfig();
        assert.strictEqual(saves.length, 1, fixture.name + ': an unedited Save must post once');
        assert.strictEqual(saves[0].config, fixture.text, fixture.name + ': an unedited Save must submit the bytes the server sent');
        assert.strictEqual(
            JSON.parse(saves[0].wire).config,
            fixture.text,
            fixture.name + ': the serialized request body must carry the same bytes'
        );
        assert.strictEqual(saves[0].protocol, 'telemt', fixture.name + ': the Save must name the protocol it read');
    }

    // 2. A real edit still saves: the operator's text is what is submitted.
    servedConfig = fixtures[0].text;
    saves.length = 0;
    await w.showServerConfig('telemt');
    const edited = lf(servedConfig) + '# added by the operator\n';
    textarea.value = edited;
    await w.saveServerConfig();
    assert.strictEqual(saves.length, 1, 'an edited Save must post once');
    assert.strictEqual(saves[0].config, edited, "an edited Save must submit the operator's text");

    // 3. The boundary is the telemt editor only: another protocol still submits
    //    what the control holds, which is its unchanged behaviour.
    servedConfig = fixtures[0].text;
    saves.length = 0;
    await w.showServerConfig('vless');
    assert.strictEqual(textarea.value, lf(servedConfig), 'control: the textarea shows the LF form');
    await w.saveServerConfig();
    assert.strictEqual(saves.length, 1, 'control: a non-telemt Save must post once');
    assert.strictEqual(saves[0].config, lf(servedConfig), 'control: a non-telemt editor must still submit what the control holds');

    console.log('EDITOR_ROUNDTRIP_SUCCESS');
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
	if !strings.Contains(string(out), "EDITOR_ROUNDTRIP_SUCCESS") {
		t.Fatalf("editor round-trip test did not report success. Output:\n%s", string(out))
	}
}

// serverConfigModalMarkup returns the shipped config modal block from server.html.
// The block ends where the next modal's comment begins.
func serverConfigModalMarkup(t *testing.T, serverHTML string) string {
	t.Helper()
	const start = `<!-- ===== Server Config Modal ===== -->`
	from := strings.Index(serverHTML, start)
	if from < 0 {
		t.Fatalf("server.html must contain the server config modal block")
	}
	rest := serverHTML[from+len(start):]
	end := strings.Index(rest, "<!--")
	if end < 0 {
		t.Fatalf("server config modal block must be followed by another template section")
	}
	block := rest[:end]
	if !strings.Contains(block, `id="serverConfigText"`) {
		t.Fatalf("server config modal block must hold the config textarea")
	}
	return block
}

// requireJSDOMForEditorRoundTrip resolves jsdom for this file's guard. The shared
// requireJSDOM skips when the module is absent, and a skip prints the same green
// result as a pass, so a reverted fix would ship unnoticed. This guard fails
// closed instead and leaves the shared helper untouched for other suites.
func requireJSDOMForEditorRoundTrip(t *testing.T) string {
	t.Helper()
	nodePath, err := findNodeBinary()
	if err != nil {
		t.Fatalf("node is required to exercise the shipped editor control: %v", err)
	}
	out, err := execNodeScript(nodePath, jsdomBootstrapSnippet+`console.log("JSDOM_READY");`)
	if err != nil {
		t.Fatalf("jsdom is required to exercise the shipped editor control: %v\nOutput:\n%s", err, string(out))
	}
	if strings.Contains(string(out), "JSDOM_NOT_AVAILABLE") {
		t.Fatalf("jsdom is required to exercise the shipped editor control (set NODE_PATH): %s", string(out))
	}
	return nodePath
}
