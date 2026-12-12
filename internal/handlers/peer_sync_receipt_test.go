package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
)

func TestPeerChangeReceiptConvergedContext(t *testing.T) {
	for _, name := range []string{"nil", "no_effect", "canceled", "released"} {
		t.Run(name, func(t *testing.T) {
			h, db, _ := setupTestHandlers(t)
			ctx := t.Context()
			var receipt *database.PeerSyncReceipt
			if name != "nil" {
				if name == "canceled" {
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				}
				ctx, receipt = db.BeginPeerRuntimeChange(ctx)
				defer receipt.Release()
				if name == "released" {
					receipt.Release()
				}
			}
			w := httptest.NewRecorder()
			confirmed := h.peerChangeReceiptConvergedContext(w, ctx, receipt)
			if name == "no_effect" {
				if !confirmed || w.Body.Len() != 0 {
					t.Fatalf("no-effect receipt refused: confirmed=%v body=%s", confirmed, w.Body.String())
				}
				return
			}
			if confirmed || w.Code != http.StatusInternalServerError {
				t.Fatalf("invalid receipt confirmed: confirmed=%v status=%d", confirmed, w.Code)
			}
			assertToggleReceiptFailure(t, w)
		})
	}
}
