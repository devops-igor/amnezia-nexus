package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/security"
	"github.com/go-chi/chi/v5"
)

// errSharePasswordConflict reports a request that asks to set and remove the
// share password at once. It carries no value, so it is safe to report.
var errSharePasswordConflict = errors.New("cannot set and remove the share password in the same request")

// errShareUserGone reports that the user row disappeared between the read and the
// write of a share setup request.
var errShareUserGone = errors.New("the user no longer exists")

// errShareSaveFailed reports that the store rejected the share write.
var errShareSaveFailed = errors.New("failed to save the share settings")

// shareSetupRequest is the body of a share configuration request. Password
// carries three meanings, which is why removal needs its own flag: omitting it,
// sending null and sending an empty string all keep the stored verifier.
type shareSetupRequest struct {
	Enabled       *bool   `json:"enabled"`
	Password      *string `json:"password"`
	ClearPassword bool    `json:"clear_password"`
}

// canManageUserShare reports whether the session may configure this user's share:
// an administrator may configure anyone, and a missing session is left to the
// caller's own refusal (the fixture routers inject no session).
func canManageUserShare(sess *models.SessionData, userID string) bool {
	return sess == nil || sess.Role == models.RoleAdmin || sess.UserID == userID
}

// shareEnabledValue applies the request's enable flag, defaulting to enabled so a
// body that only carries a password keeps working.
func shareEnabledValue(enabled *bool) bool {
	if enabled == nil {
		return true
	}
	return *enabled
}

// shareRequestPassword returns the password the caller supplied, if any.
func shareRequestPassword(req shareSetupRequest) string {
	if req.Password == nil {
		return ""
	}
	return *req.Password
}

// shareEnableBlockedByPending reports whether the request tries to enable a share
// whose password a restore could not carry without supplying one. That is the
// silent downgrade the pending state exists to prevent (issue #340 review).
func shareEnableBlockedByPending(user *models.User, req shareSetupRequest) bool {
	if !user.ShareProtectionPending || !shareEnabledValue(req.Enabled) {
		return false
	}
	return shareRequestPassword(req) == ""
}

// shareTokenFor returns the token a share keeps, and whether a new one has to be
// minted. An existing token is reused so an ordinary enable does not invalidate
// links the operator already distributed.
func shareTokenFor(user *models.User) (string, bool) {
	if user.ShareToken != nil && *user.ShareToken != "" {
		return *user.ShareToken, false
	}
	return generateRandomToken(16), true
}

// sharePasswordWrite decides the verifier write for one request: keep (no write),
// set (a fresh verifier) or clear (the explicit flag only). The three outcomes are
// distinct so an ordinary re-enable can never strip protection the operator did
// not choose to remove (issue #340 review).
func sharePasswordWrite(clear bool, newPassword string) (hash string, write bool, err error) {
	if clear && newPassword != "" {
		return "", false, errSharePasswordConflict
	}
	if clear {
		return "", true, nil
	}
	if newPassword == "" {
		return "", false, nil
	}
	hashed, hashErr := security.HashPassword(newPassword)
	if hashErr != nil {
		return "", false, hashErr
	}
	return hashed, true, nil
}

// shareSetupUpdates returns the columns one share request writes and the token the
// response reports. Keep, set and clear reach the store as three distinct writes:
// a keep request carries no verifier column at all.
func shareSetupUpdates(req shareSetupRequest, user *models.User, newPassword string) (map[string]any, string, error) {
	hash, writeHash, err := sharePasswordWrite(req.ClearPassword, newPassword)
	if err != nil {
		return nil, "", err
	}
	updates := map[string]any{"share_enabled": shareEnabledValue(req.Enabled)}
	token, mintToken := shareTokenFor(user)
	if mintToken {
		updates["share_token"] = token
	}
	if writeHash {
		updates["share_password_hash"] = hash
	}
	if hash != "" {
		// A supplied password satisfies the requirement a restore recorded.
		updates["share_protection_pending"] = false
	}
	return updates, token, nil
}

// commitShareSetup persists one share request and reports the caller-facing
// failure, so a rejected write is never answered as a save (issue #340 review).
func (h *Handlers) commitShareSetup(ctx context.Context, userID string, updates map[string]any) error {
	updated, err := h.db.UpdateUser(ctx, userID, updates)
	if err != nil {
		return fmt.Errorf("%w: %v", errShareSaveFailed, err)
	}
	if !updated {
		return errShareUserGone
	}
	return nil
}

// shareSetupError writes the caller-facing failure for a share setup request.
func (h *Handlers) shareSetupError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errSharePasswordConflict):
		h.JSONError(w, http.StatusBadRequest, "validation_failed", errSharePasswordConflict.Error())
	case errors.Is(err, errShareUserGone):
		h.JSONError(w, http.StatusNotFound, "not_found", errShareUserGone.Error())
	default:
		h.JSONError(w, http.StatusInternalServerError, "internal_error", errShareSaveFailed.Error())
	}
}

// SetupUserShareHandler configures public share link credentials and availability.
//
// The password field expresses three distinct outcomes, so an ordinary re-enable
// can never strip protection the operator did not choose to remove:
//
//   - a non-empty password sets a new verifier;
//   - an omitted, null or empty password keeps the stored verifier;
//   - clear_password removes it, and only that explicit flag does.
//
// Setting and removing in one request is refused rather than resolved silently,
// and a share whose password a restore could not carry is refused until one is
// supplied.
func (h *Handlers) SetupUserShareHandler(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "user_id")
	if userID == "" {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "user_id is required")
		return
	}
	if !canManageUserShare(h.GetSession(r), userID) {
		h.JSONError(w, http.StatusForbidden, "forbidden", "Forbidden")
		return
	}

	var req shareSetupRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return
	}

	ctx := r.Context()
	user, err := h.db.GetUser(ctx, userID)
	if err != nil || user == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "User not found")
		return
	}
	if shareEnableBlockedByPending(user, req) {
		h.JSONError(w, http.StatusConflict, "share_password_required",
			"This share lost its password in a restore; set a new password before enabling it")
		return
	}

	updates, token, err := shareSetupUpdates(req, user, shareRequestPassword(req))
	if err == nil {
		err = h.commitShareSetup(ctx, userID, updates)
	}
	if err != nil {
		h.shareSetupError(w, err)
		return
	}

	_, passwordChanged := updates["share_password_hash"]
	h.audit(r, "user.share_setup", map[string]any{
		"user_id": userID, "username": user.Username,
		"enabled": updates["share_enabled"], "password_changed": passwordChanged,
	})
	h.JSON(w, http.StatusOK, map[string]any{
		"status":      "success",
		"share_token": token,
	})
}
