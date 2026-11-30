package handlers

import (
	"net/http"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/security"
	"github.com/go-chi/chi/v5"
)

// SetupUserShareHandler configures public share link credentials and availability.
func (h *Handlers) SetupUserShareHandler(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "user_id")
	if userID == "" {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "user_id is required")
		return
	}

	sess := h.GetSession(r)
	if sess != nil && sess.Role != models.RoleAdmin && sess.UserID != userID {
		h.JSONError(w, http.StatusForbidden, "forbidden", "Forbidden")
		return
	}

	var req struct {
		Enabled  *bool   `json:"enabled"`
		Password *string `json:"password"`
	}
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

	shareEnabled := true
	if req.Enabled != nil {
		shareEnabled = *req.Enabled
	}
	updates := map[string]any{"share_enabled": shareEnabled}

	token := ""
	if user.ShareToken != nil && *user.ShareToken != "" {
		token = *user.ShareToken
	} else {
		token = generateRandomToken(16)
		updates["share_token"] = token
	}

	if req.Password != nil {
		hash := ""
		if *req.Password != "" {
			hash, _ = security.HashPassword(*req.Password)
		}
		updates["share_password_hash"] = hash
	}

	_, _ = h.db.UpdateUser(ctx, userID, updates)

	h.audit(r, "user.share_setup", map[string]any{"user_id": userID, "username": user.Username, "enabled": updates["share_enabled"]})
	h.JSON(w, http.StatusOK, map[string]any{
		"status":      "success",
		"share_token": token,
	})
}
