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
	"github.com/devops-igor/amnezia-nexus/internal/security"
)

// seedShareUser stores a user whose share carries verifier and token, and
// returns the stored user id.
func seedShareUser(t *testing.T, h *Handlers, id, username string, verifier *string, token *string, enabled bool) {
	t.Helper()
	user := &models.User{
		ID: id, Username: username, PasswordHash: "login-hash",
		Role: models.RoleUser, Enabled: true, CreatedAt: time.Now(),
		ShareEnabled: enabled, ShareToken: token, SharePasswordHash: verifier,
	}
	if _, err := h.db.CreateUser(context.Background(), user); err != nil {
		t.Fatalf("seed %s: %v", username, err)
	}
}

// shareVerifierMatches reports whether a stored verifier still accepts password.
func shareVerifierMatches(verifier *string, password string) bool {
	if verifier == nil || *verifier == "" {
		return false
	}
	return security.CheckPasswordHash(password, *verifier)
}

// TestShareSetupBlankPasswordKeepsProtection is the AUD-340-02 regression at the
// handler boundary: the ordinary re-enable an operator performs (enable, leave
// the password field blank) must keep the stored verifier, and the re-enabled
// link must still demand the password.
func TestShareSetupBlankPasswordKeepsProtection(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const sharePassword = "ShareSecret123!"
	verifier := fixturePasswordHash(t, sharePassword)
	seedShareUser(t, h, "blank-keep", "blankkeep", &verifier, nil, false)

	// Exactly what the shipped Share modal sends for an ordinary re-enable.
	code, token := shareSetup(t, h, "blank-keep", map[string]any{"enabled": true, "password": ""})
	if code != http.StatusOK || token == "" {
		t.Fatalf("blank re-enable = %d, token %q; want 200 with a token", code, token)
	}

	stored, err := db.GetUser(ctx, "blank-keep")
	if err != nil || stored == nil {
		t.Fatalf("reload user: %v", err)
	}
	if !stored.ShareEnabled {
		t.Error("the share must be enabled after the re-enable")
	}
	if !shareVerifierMatches(stored.SharePasswordHash, sharePassword) {
		t.Error("a blank password must keep the stored verifier, not clear it")
	}

	// The re-enabled link demands the password.
	if w := shareCall(h, http.MethodGet, "/api/share/"+token+"/connections"); w.Code != http.StatusUnauthorized {
		t.Errorf("connection list with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCall(h, http.MethodPost, "/api/share/"+token+"/config/cfg-1"); w.Code != http.StatusUnauthorized {
		t.Errorf("config download with no share session = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}
	if w := shareCallWithSession(h, token, http.MethodGet, "/api/share/"+token+"/connections"); w.Code != http.StatusOK {
		t.Errorf("connection list with a share session = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	wrong, _ := json.Marshal(map[string]any{"password": "not-the-share-password"})
	wrongW := sharePostJSON(h, "/api/share/"+token+"/auth", wrong)
	if wrongW.Code != http.StatusUnauthorized {
		t.Errorf("wrong password = %d, want 401 (body: %s)", wrongW.Code, wrongW.Body.String())
	}
	right, _ := json.Marshal(map[string]any{"password": sharePassword})
	rightW := sharePostJSON(h, "/api/share/"+token+"/auth", right)
	if rightW.Code != http.StatusOK {
		t.Errorf("correct password = %d, want 200 (body: %s)", rightW.Code, rightW.Body.String())
	}
}

// TestShareSetupPasswordIntentMatrix pins the three outcomes: keep (omitted,
// null or blank), set (non-empty) and clear (explicit flag only).
func TestShareSetupPasswordIntentMatrix(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const original = "ShareSecret123!"
	originalVerifier := fixturePasswordHash(t, original)

	cases := []struct {
		name        string
		body        map[string]any
		wantCode    int
		wantKept    bool
		wantNew     string
		wantCleared bool
	}{
		{
			name:     "omitted password keeps the verifier",
			body:     map[string]any{"enabled": true},
			wantCode: http.StatusOK, wantKept: true,
		},
		{
			name:     "null password keeps the verifier",
			body:     map[string]any{"enabled": true, "password": nil},
			wantCode: http.StatusOK, wantKept: true,
		},
		{
			name:     "blank password keeps the verifier",
			body:     map[string]any{"enabled": true, "password": ""},
			wantCode: http.StatusOK, wantKept: true,
		},
		{
			name:     "non-empty password replaces the verifier",
			body:     map[string]any{"enabled": true, "password": "ReplacementSharePass123!"},
			wantCode: http.StatusOK, wantNew: "ReplacementSharePass123!",
		},
		{
			name:     "explicit clear removes the verifier",
			body:     map[string]any{"enabled": true, "clear_password": true},
			wantCode: http.StatusOK, wantCleared: true,
		},
		{
			name:     "clear together with a new password is refused",
			body:     map[string]any{"enabled": true, "clear_password": true, "password": "ConflictingPass123!"},
			wantCode: http.StatusBadRequest, wantKept: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			userID := "intent-" + strings.ReplaceAll(tc.name, " ", "-")
			verifier := originalVerifier
			seedShareUser(t, h, userID, strings.ToLower(userID), &verifier, nil, false)

			code, _ := shareSetup(t, h, userID, tc.body)
			if code != tc.wantCode {
				t.Fatalf("share setup = %d, want %d", code, tc.wantCode)
			}

			stored, err := db.GetUser(ctx, userID)
			if err != nil || stored == nil {
				t.Fatalf("reload %s: %v", userID, err)
			}
			switch {
			case tc.wantKept:
				if !shareVerifierMatches(stored.SharePasswordHash, original) {
					t.Error("the stored verifier was not kept")
				}
			case tc.wantNew != "":
				if !shareVerifierMatches(stored.SharePasswordHash, tc.wantNew) {
					t.Error("the replacement verifier does not accept the new password")
				}
				if shareVerifierMatches(stored.SharePasswordHash, original) {
					t.Error("the old password still verifies after a replacement")
				}
			case tc.wantCleared:
				if stored.SharePasswordHash != nil && *stored.SharePasswordHash != "" {
					t.Error("clear_password did not remove the verifier")
				}
			}
		})
	}
}

// TestShareSetupBlankOnPasswordlessShareStaysPasswordless is the control for the
// matrix: blank means "keep the stored state", and a share with no verifier had
// none to keep.
func TestShareSetupBlankOnPasswordlessShareStaysPasswordless(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	seedShareUser(t, h, "pwless-keep", "pwlesskeep", nil, nil, false)
	code, token := shareSetup(t, h, "pwless-keep", map[string]any{"enabled": true, "password": ""})
	if code != http.StatusOK || token == "" {
		t.Fatalf("passwordless enable = %d, token %q; want 200 with a token", code, token)
	}
	stored, err := db.GetUser(ctx, "pwless-keep")
	if err != nil || stored == nil {
		t.Fatalf("reload user: %v", err)
	}
	if stored.SharePasswordHash != nil && *stored.SharePasswordHash != "" {
		t.Error("a passwordless share must not gain a verifier from a blank field")
	}
	if w := shareCall(h, http.MethodGet, "/api/share/"+token+"/connections"); w.Code != http.StatusOK {
		t.Errorf("passwordless share connection list = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
}

// TestShareSetupResponseCarriesNoVerifier keeps the password out of the response:
// the operator receives the link, never the stored verification material.
func TestShareSetupResponseCarriesNoVerifier(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	const sharePassword = "ShareSecret123!"
	verifier := fixturePasswordHash(t, sharePassword)
	seedShareUser(t, h, "no-echo", "noecho", &verifier, nil, false)

	body := shareSetupResponse(t, h, "no-echo", map[string]any{"enabled": true, "password": ""}).Body.String()
	if strings.Contains(body, verifier) || strings.Contains(body, sharePassword) || strings.Contains(body, "$2a$") {
		t.Error("share setup response echoed the password or its verifier")
	}
	stored, err := db.GetUser(ctx, "no-echo")
	if err != nil || stored == nil {
		t.Fatalf("reload user: %v", err)
	}
	if !shareVerifierMatches(stored.SharePasswordHash, sharePassword) {
		t.Error("the verifier must survive the request that reports it back")
	}
}

// sharePostJSON posts a JSON body to the share router.
func sharePostJSON(h *Handlers, path string, body []byte) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	setupFullShareRouter(h).ServeHTTP(w, req)
	return w
}

// shareSetup posts a share-setup body as an administrator and returns the token
// the response carries.
func shareSetup(t *testing.T, h *Handlers, userID string, body map[string]any) (int, string) {
	t.Helper()
	w := shareSetupResponse(t, h, userID, body)
	var result struct {
		ShareToken string `json:"share_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	return w.Code, result.ShareToken
}

// shareSetupResponse posts a share-setup body as an administrator.
func shareSetupResponse(t *testing.T, h *Handlers, userID string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode share setup: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/users/"+userID+"/share/setup", bytes.NewReader(payload))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "backup-admin", Role: models.RoleAdmin,
	}))
	w := httptest.NewRecorder()
	setupFullUsersRouter(h).ServeHTTP(w, req)
	return w
}
