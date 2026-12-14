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

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// mtprotoOnlySettings is a settings document the service applies as written and
// that names no WEB setting at all, which is the shape an MTProto-only install
// leaves behind.
const mtprotoOnlySettings = "PROXY_MODE='mtproto'\nPROXY_PORT='443'\nPROXY_DOMAIN='proxy.example.com'\n"

// saveTelemtConfig serves one telemt settings save and returns the response.
func saveTelemtConfig(t *testing.T, r http.Handler, serverID int64, config string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(models.ServerConfigSaveRequest{Protocol: "telemt", Config: config})
	if err != nil {
		t.Fatalf("marshal save request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/server_config/save", serverID), bytes.NewReader(body))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

// errorAnswer decodes an error response into its code and the operator-facing
// detail, so an assertion compares words rather than JSON escaping.
func errorAnswer(t *testing.T, rec *httptest.ResponseRecorder) (code, detail string) {
	t.Helper()
	var answer struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("error response is not JSON: %v (%s)", err, rec.Body.String())
	}
	return answer.Error, answer.Detail
}

// TestTelemtSaveRefusalsLeaveHostFileUntouched is the refusal proof: a document
// the service would not apply is refused before the server is contacted, nothing
// is written, and the file the host holds keeps its bytes.
func TestTelemtSaveRefusalsLeaveHostFileUntouched(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		says    []string
		notSays []string
	}{
		{
			name:   "inline comment after a value",
			config: "PROXY_PORT=8443 # moved off 443\n",
			says:   []string{"line 1", "PROXY_PORT", "whole line starting with #"},
		},
		{
			name:   "inline comment on an unterminated final assignment",
			config: "PROXY_PORT=8443 # change",
			says:   []string{"line 1", "PROXY_PORT", "whole line starting with #"},
		},
		{
			name:   "wrongly cased key names the submitted key",
			config: "proxy_port=8443\n",
			says:   []string{"line 1", "proxy_port", "upper case letters"},
		},
		{
			name:   "spaces after a closing quote",
			config: "PROXY_MODE='web'  \n",
			says:   []string{"line 1", "PROXY_MODE", "closing quote is the last character"},
		},
		{
			name:   "unterminated last line",
			config: "PROXY_MODE='mtproto'\nPROXY_PORT='8443'",
			says:   []string{"line 2", "PROXY_PORT", "never reads a last line without one"},
		},
		{
			name:   "carrier list cleared in manager telemt mode",
			config: "MTPROXYL_MODE='manager'\nENGINE_KIND='telemt'\nPROXY_MODE='combined'\nWEB_CARRIERS='websocket,https,webrtc'\n",
			says:   []string{"line 4", "WEB_CARRIERS", "clears it to an empty list"},
		},
		{
			name:   "proxy protocol spelling the loader rewrites",
			config: "PROXY_MODE='mtproto'\nPROXY_PROTOCOL=TRUE\n",
			says:   []string{"line 2", "PROXY_PROTOCOL", `uses "false"`},
		},
		{
			name:   "blank decoy mode the loader rewrites",
			config: "PROXY_MODE='combined'\nWEB_DECOY_MODE=''\n",
			says:   []string{"line 2", "WEB_DECOY_MODE", `uses "empty"`},
		},
		{
			name:   "geoblock mode the service does not support",
			config: "PROXY_MODE='mtproto'\nGEOBLOCK_MODE='allow'\n",
			says:   []string{"line 2", "GEOBLOCK_MODE", `uses "blacklist"`},
		},
		{
			name:   "blank geoblock mode the service rewrites",
			config: "PROXY_MODE='mtproto'\nGEOBLOCK_MODE=''\n",
			says:   []string{"line 2", "GEOBLOCK_MODE", `uses "blacklist"`},
		},
		{
			name:    "mode wins over a non canonical web flag",
			config:  "PROXY_MODE='combined'\nWEB_ENABLED='yes'\n",
			says:    []string{"line 2", "WEB_ENABLED", `sets WEB_ENABLED to "true"`},
			notSays: []string{`runs with "false"`},
		},
		{
			name:   "unknown setting",
			config: "PROXY_MODE='mtproto'\nPROXY_FASTPATH='1'\n",
			says:   []string{"line 2", "PROXY_FASTPATH", "has no such setting"},
		},
		{
			name:   "duplicate setting",
			config: "PROXY_PORT='443'\nPROXY_PORT='8443'\n",
			says:   []string{"line 2", "PROXY_PORT", "line 1"},
		},
		{
			name:   "port the service would rewrite",
			config: "PROXY_MODE='mtproto'\nPROXY_PORT='99999'\n",
			says:   []string{"line 2", "PROXY_PORT", "uses 443 instead"},
		},
		{
			name:   "transport mode the service does not know",
			config: "PROXY_MODE='bridge'\n",
			says:   []string{"line 1", "PROXY_MODE", `uses "mtproto"`},
		},
		{
			name:   "secret mode the service rewrites",
			config: "WEB_SECRET_MODE='ee'\n",
			says:   []string{"line 1", "WEB_SECRET_MODE", `uses "dd"`},
		},
		{
			name:   "base path the service clears",
			config: "WEB_BASE_PATH='/panel'\n",
			says:   []string{"line 1", "WEB_BASE_PATH", "uses an empty base path"},
		},
		{
			name:   "bind address the service refuses to start with",
			config: "PROXY_BIND_IP='0.0.0.0'\n",
			says:   []string{"line 1", "PROXY_BIND_IP", "refuses to start"},
		},
		{
			name:   "mode and web flag disagree",
			config: "PROXY_MODE='mtproto'\nWEB_ENABLED='true'\n",
			says:   []string{"line 2", "WEB_ENABLED", `sets WEB_ENABLED to "false"`},
		},
		{
			name:   "windows line endings",
			config: "PROXY_MODE='mtproto'\r\nPROXY_PORT='443'\r\n",
			says:   []string{"line 1", "Windows line endings"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mockSSH, pool, r, serverID := telemtReadFixture(t, []byte(mtprotoOnlySettings), map[string]any{"telemt": map[string]any{"installed": true}})
			uploads := 0
			mockSSH.uploadFn = func(_ context.Context, _ string, _ []byte) error {
				uploads++
				return nil
			}

			rec := saveTelemtConfig(t, r, serverID, tc.config)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("save of a document the service would not apply = %d %s, want 400", rec.Code, rec.Body.String())
			}
			if checkouts := pool.Checkouts(); checkouts != 0 {
				t.Fatalf("refused save checked out an SSH client %d time(s), want 0", checkouts)
			}
			if uploads != 0 {
				t.Fatalf("refused save wrote to the host %d time(s)", uploads)
			}
			if stored := mockSSH.uploadedFiles[telemtSettingsPath]; string(stored) != mtprotoOnlySettings {
				t.Fatalf("refused save changed the stored file: got %q, want %q", stored, mtprotoOnlySettings)
			}
			body := rec.Body.String()
			refusalCode, detail := errorAnswer(t, rec)
			if refusalCode != "settings_not_appliable" {
				t.Fatalf("refusal carries code %q, want settings_not_appliable: %s", refusalCode, body)
			}
			for _, want := range tc.says {
				if !strings.Contains(detail, want) {
					t.Fatalf("refusal %q does not carry %q", detail, want)
				}
			}
			for _, unwanted := range tc.notSays {
				if strings.Contains(detail, unwanted) {
					t.Fatalf("refusal %q makes the wrong claim %q", detail, unwanted)
				}
			}
			if strings.Contains(body, `"config"`) {
				t.Fatalf("refusal returned settings text: %s", body)
			}
		})
	}
}

// TestTelemtFaithfulEditSaves is the first control: a document that matches the
// grammar still saves, and the host receives exactly the submitted bytes. The
// checkout count proves the refusal counter above observes real acquisitions.
func TestTelemtFaithfulEditSaves(t *testing.T) {
	mockSSH, pool, r, serverID := telemtReadFixture(t, []byte(mtprotoOnlySettings), map[string]any{"telemt": map[string]any{"installed": true}})
	uploads := 0
	mockSSH.uploadFn = func(_ context.Context, _ string, _ []byte) error {
		uploads++
		return nil
	}
	edited := "# moved off 443 for a co-hosted service\nPROXY_MODE='mtproto'\nPROXY_PORT='8443'\nPROXY_DOMAIN='proxy.example.com'\n"

	rec := saveTelemtConfig(t, r, serverID, edited)

	if rec.Code != http.StatusOK {
		t.Fatalf("save of a faithful edit = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if checkouts := pool.Checkouts(); checkouts != 1 {
		t.Fatalf("faithful save checked out %d SSH client(s), want 1", checkouts)
	}
	if uploads != 1 {
		t.Fatalf("faithful save wrote to the host %d time(s), want 1", uploads)
	}
	if stored := mockSSH.uploadedFiles[telemtSettingsPath]; string(stored) != edited {
		t.Fatalf("saved bytes differ from the submitted edit: got %q, want %q", stored, edited)
	}
}

// TestTelemtMTProtoOnlyFileSavesUnchanged is the second control: a file with no WEB
// settings, saved exactly as the host holds it, is accepted and leaves the bytes
// identical.
func TestTelemtMTProtoOnlyFileSavesUnchanged(t *testing.T) {
	mockSSH, pool, r, serverID := telemtReadFixture(t, []byte(mtprotoOnlySettings), map[string]any{"telemt": map[string]any{"installed": true}})

	rec := saveTelemtConfig(t, r, serverID, mtprotoOnlySettings)

	if rec.Code != http.StatusOK {
		t.Fatalf("unchanged save of an MTProto-only file = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if checkouts := pool.Checkouts(); checkouts != 1 {
		t.Fatalf("unchanged save checked out %d SSH client(s), want 1", checkouts)
	}
	if stored := mockSSH.uploadedFiles[telemtSettingsPath]; string(stored) != mtprotoOnlySettings {
		t.Fatalf("unchanged save rewrote the file: got %q, want %q", stored, mtprotoOnlySettings)
	}
}

// TestTelemtCanonicalValuesAndEngineBranchSave holds the accepted spellings the
// refusal rules must keep: the canonical PROXY_PROTOCOL and WEB_DECOY_MODE words,
// and the WebRTC carrier list in the two engine branches the loader reads it in.
func TestTelemtCanonicalValuesAndEngineBranchSave(t *testing.T) {
	configs := []struct {
		name   string
		config string
	}{
		{"canonical proxy protocol true", "PROXY_MODE='mtproto'\nPROXY_PROTOCOL='true'\n"},
		{"explicit default geoblock mode", "PROXY_MODE='mtproto'\nGEOBLOCK_MODE='blacklist'\n"},
		{"whitelist geoblock mode", "PROXY_MODE='mtproto'\nGEOBLOCK_MODE='whitelist'\n"},
		{"canonical decoy mode empty", "PROXY_MODE='combined'\nWEB_ENABLED='true'\nWEB_DECOY_MODE='empty'\n"},
		{"engine carrier list on mtdd", "ENGINE_KIND='mtdd'\nPROXY_MODE='combined'\nWEB_CARRIERS='websocket,https,webrtc'\n"},
		{"engine carrier list in reanimator mode", "MTPROXYL_MODE='reanimator'\nPROXY_MODE='combined'\nWEB_CARRIERS='websocket,https,webrtc'\n"},
	}
	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			mockSSH, pool, r, serverID := telemtReadFixture(t, []byte(mtprotoOnlySettings), map[string]any{"telemt": map[string]any{"installed": true}})
			uploads := 0
			mockSSH.uploadFn = func(_ context.Context, _ string, _ []byte) error {
				uploads++
				return nil
			}

			rec := saveTelemtConfig(t, r, serverID, tc.config)

			if rec.Code != http.StatusOK {
				t.Fatalf("save = %d %s, want 200", rec.Code, rec.Body.String())
			}
			if checkouts := pool.Checkouts(); checkouts != 1 {
				t.Fatalf("save checked out %d SSH client(s), want 1", checkouts)
			}
			if uploads != 1 {
				t.Fatalf("save wrote to the host %d time(s), want 1", uploads)
			}
			if stored := mockSSH.uploadedFiles[telemtSettingsPath]; string(stored) != tc.config {
				t.Fatalf("saved bytes differ from the submitted document: got %q, want %q", stored, tc.config)
			}
		})
	}
}
