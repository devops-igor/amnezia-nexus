package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const telemtSettingsPath = "/opt/mtproxyl/settings.conf"

// telemtStoredSettings is the settings document a fixture host holds for an
// installed MTProxyL, written to the path the panel manages
// (/opt/mtproxyl/settings.conf). A telemt read returns the stored bytes or an
// error and never a placeholder, so a fixture that reads telemt configuration has
// to model a host that has the file.
//
// The exact bytes are a stand-in: this unit proves the read returns what the host
// stores, not that the file's grammar is anything in particular. Fidelity is the
// property under test, so no fixture here claims to model MTProxyL's settings
// syntax.
var telemtStoredSettings = []byte("stand-in settings document\nanother line\n")

// storedSettingsShapes are the documents the read must return unchanged. The
// CR-bearing shapes belong here because a read may be byte-exact while the save
// still rewrites the file if the editor normalises what it hands back, which the
// shipped-control test in the web package covers.
//
// Only the shapes whose text the settings loader would apply are in
// savableSettingsShapes below: a document whose lines end with a carriage return,
// or whose last line assigns a setting with no terminating newline, is now refused
// by the save path, so its stored bytes are proven untouched by
// TestTelemtSaveRefusalsLeaveHostFileUntouched instead.
var storedSettingsShapes = []struct {
	name   string
	stored []byte
}{
	{"newline terminated last line", []byte("stand-in line one\nstand-in line two\n")},
	{"no trailing newline", []byte("stand-in line one\nstand-in line two")},
	{"crlf terminated lines", []byte("stand-in line one\r\nstand-in line two\r\n")},
	{"mixed line endings", []byte("stand-in one\r\nstand-in two\nstand-in three\rstand-in four\r\n")},
}

// savableSettingsShapes are the stored documents a save can still accept, in the
// shapes whose trailing bytes the trimmed read path lost: a trailing blank line
// and a final comment with no newline. The save's byte fidelity is the property,
// so the trailing whitespace stays part of the fixture.
var savableSettingsShapes = []struct {
	name   string
	stored []byte
}{
	{"newline terminated last line", []byte("PROXY_MODE='mtproto'\nPROXY_PORT='443'\n")},
	{"trailing blank line", []byte("PROXY_MODE='mtproto'\nPROXY_PORT='443'\n\n")},
	{"unterminated final comment", []byte("PROXY_MODE='mtproto'\n# comment with no newline")},
}

// telemtReadFixture seeds a host that holds one telemt settings document and
// returns the router serving the config editor.
func telemtReadFixture(t *testing.T, stored []byte, protocols map[string]any) (*testMockSSHClient, *testMockSSHPool, http.Handler, int64) {
	t.Helper()
	hostFiles := map[string][]byte{}
	if stored != nil {
		hostFiles[telemtSettingsPath] = stored
	}
	mockSSH := &testMockSSHClient{uploadedFiles: hostFiles}
	h, db, _ := setupTestHandlersWithMockSSH(t, mockSSH)
	pool, ok := h.sshPool.(*testMockSSHPool)
	if !ok {
		t.Fatalf("fixture ssh pool has type %T, want *testMockSSHPool", h.sshPool)
	}

	server := &models.Server{
		Name:      "Telemt-read",
		Host:      "192.0.2.40",
		SSHUser:   "root",
		Protocols: protocols,
	}
	serverID, err := db.CreateServer(context.Background(), server)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	return mockSSH, pool, setupFullServerRouter(h), serverID
}

// serviceConfigRead serves one server_config read. The admin session is attached
// because the protocols whose behaviour the unchanged-path control pins require
// one.
func serviceConfigRead(t *testing.T, r http.Handler, serverID int64, protocol string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(models.ProtocolRequest{Protocol: protocol})
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/server_config", serverID), bytes.NewReader(body))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{Role: models.RoleAdmin}))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

// readConfigField decodes a read response and reports the config text it carries,
// plus whether the response carried one at all.
func readConfigField(t *testing.T, rec *httptest.ResponseRecorder) (string, bool) {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode read response %q: %v", rec.Body.String(), err)
	}
	config, ok := payload["config"]
	if !ok {
		return "", false
	}
	text, isText := config.(string)
	if !isText {
		t.Fatalf("config field is not text: %T", config)
	}
	return text, true
}

// TestTelemtConfigReadReturnsStoredBytes is acceptance proof 1 and 2: a file whose
// last line is newline-terminated and a file with no trailing newline both read
// back byte-identical.
func TestTelemtConfigReadReturnsStoredBytes(t *testing.T) {
	for _, shape := range storedSettingsShapes {
		t.Run(shape.name, func(t *testing.T) {
			_, _, r, serverID := telemtReadFixture(t, shape.stored, map[string]any{"telemt": map[string]any{"installed": true}})

			rec := serviceConfigRead(t, r, serverID, "telemt")
			if rec.Code != http.StatusOK {
				t.Fatalf("telemt read = %d %s, want 200", rec.Code, rec.Body.String())
			}
			readBack, present := readConfigField(t, rec)
			if !present {
				t.Fatalf("telemt read returned no config field: %s", rec.Body.String())
			}
			if readBack != string(shape.stored) {
				t.Fatalf("telemt read changed the stored bytes: got %q, want %q", readBack, shape.stored)
			}
		})
	}
}

// TestTelemtUnchangedSaveKeepsStoredBytes is acceptance proof 4 alone: a save
// built from a read of an unchanged file leaves the host's bytes untouched. It is
// asserted on the stored bytes rather than on the read's value, so it fails on
// the trimmed read path even though that path's read assertion is a separate
// claim. Only documents the settings loader applies reach the save now, so the
// shapes here are the savable ones; the reader-facing shapes stay in the read
// test above.
func TestTelemtUnchangedSaveKeepsStoredBytes(t *testing.T) {
	for _, shape := range savableSettingsShapes {
		t.Run(shape.name, func(t *testing.T) {
			mockSSH, _, r, serverID := telemtReadFixture(t, shape.stored, map[string]any{"telemt": map[string]any{"installed": true}})

			rec := serviceConfigRead(t, r, serverID, "telemt")
			readBack, present := readConfigField(t, rec)
			if rec.Code != http.StatusOK || !present {
				t.Fatalf("telemt read = %d %s, want 200 with a config field", rec.Code, rec.Body.String())
			}

			saveBody, _ := json.Marshal(models.ServerConfigSaveRequest{Protocol: "telemt", Config: readBack})
			saveReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/server_config/save", serverID), bytes.NewReader(saveBody))
			saveRec := httptest.NewRecorder()
			r.ServeHTTP(saveRec, saveReq)
			if saveRec.Code != http.StatusOK {
				t.Fatalf("save of the read document = %d %s, want 200", saveRec.Code, saveRec.Body.String())
			}

			if written := mockSSH.uploadedFiles[telemtSettingsPath]; !bytes.Equal(written, shape.stored) {
				t.Fatalf("a save built from an unchanged read rewrote the file: got %q, want %q", written, shape.stored)
			}
		})
	}
}

// TestTelemtConfigReadRefusalIsNotSavableText is acceptance proof 3: an unreadable
// file produces an error and no text, so nothing from it can be saved back over
// settings the operator never saw.
func TestTelemtConfigReadRefusalIsNotSavableText(t *testing.T) {
	_, _, r, serverID := telemtReadFixture(t, nil, map[string]any{"telemt": map[string]any{"installed": true}})

	rec := serviceConfigRead(t, r, serverID, "telemt")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("read of an unreadable telemt file = %d %s, want 500", rec.Code, rec.Body.String())
	}
	if text, present := readConfigField(t, rec); present {
		t.Fatalf("failed telemt read returned config text %q", text)
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("read_failed")) {
		t.Fatalf("failed telemt read did not report read_failed: %s", rec.Body.String())
	}
}

// TestTelemtConfigReadRefusesContentItCannotCarry proves a stored document that
// cannot be returned as a JSON string is refused rather than returned with
// replaced bytes. A JSON string is UTF-8, so carrying these bytes would silently
// alter the document.
func TestTelemtConfigReadRefusesContentItCannotCarry(t *testing.T) {
	// 0xff is never valid UTF-8, so no JSON string can reproduce it.
	_, _, r, serverID := telemtReadFixture(t, []byte{0xff, 0xfe, '\n'}, map[string]any{"telemt": map[string]any{"installed": true}})

	rec := serviceConfigRead(t, r, serverID, "telemt")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("read of a non-UTF-8 telemt file = %d %s, want 500", rec.Code, rec.Body.String())
	}
	if text, present := readConfigField(t, rec); present {
		t.Fatalf("refused telemt read returned config text %q", text)
	}
}

// TestOtherProtocolConfigReadsKeepTheirBehaviour pins the reads this change does
// not touch. They still go through the shared command runner, so a telemt-only
// read change must not alter what the other protocols return.
func TestOtherProtocolConfigReadsKeepTheirBehaviour(t *testing.T) {
	const xrayPath = "/opt/amnezia/xray/config.json"
	stored := []byte("{\n  \"inbounds\": []\n}\n")
	mockSSH := &testMockSSHClient{uploadedFiles: map[string][]byte{xrayPath: stored}}
	h, db, _ := setupTestHandlersWithMockSSH(t, mockSSH)

	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "Vless-read",
		Host:      "192.0.2.42",
		SSHUser:   "root",
		Protocols: map[string]any{"vless": map[string]any{"installed": true}},
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	r := setupFullServerRouter(h)

	rec := serviceConfigRead(t, r, serverID, models.ProtocolVLESS)
	if rec.Code != http.StatusOK {
		t.Fatalf("vless read = %d %s, want 200", rec.Code, rec.Body.String())
	}
	readBack, present := readConfigField(t, rec)
	if !present {
		t.Fatalf("vless read returned no config field: %s", rec.Body.String())
	}
	// The shared command runner trims this reply, and that behaviour is
	// deliberately unchanged for this unit: this read is untouched, not newly
	// faithful.
	if want := strings.TrimSpace(string(stored)); readBack != want {
		t.Fatalf("vless read changed: got %q, want the trimmed reply %q", readBack, want)
	}

	// An absent file still yields the placeholder at 200 on this path.
	delete(mockSSH.uploadedFiles, xrayPath)
	missing := serviceConfigRead(t, r, serverID, models.ProtocolVLESS)
	if missing.Code != http.StatusOK {
		t.Fatalf("vless read of an absent file = %d %s, want the unchanged 200", missing.Code, missing.Body.String())
	}
	placeholder, present := readConfigField(t, missing)
	if !present || placeholder != "# Configuration not found or empty" {
		t.Fatalf("vless read of an absent file = %q (present %v), want the unchanged placeholder", placeholder, present)
	}
}
