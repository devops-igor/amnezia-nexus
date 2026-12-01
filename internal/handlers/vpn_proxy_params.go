package handlers

// The two small decisions around provisioning a proxy client: whether usable credentials
// already exist, and whether this attempt may create one at all.
//
// They live together because they answer the same question from opposite sides, and the
// caller (resolveInstalledProxyParamsForProto) reads as the sequence of decisions that
// answer it.

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

// storedProxyParams returns the credentials the server's own metadata already records for
// this protocol, when they are usable. Reusing them is what keeps a re-enrollment using the
// identity the installed protocol actually published, instead of creating a second client.
func storedProxyParams(pInfo map[string]any, normProto string, srv *models.Server) (json.RawMessage, bool) {
	for _, key := range []string{"params", "protocol_params"} {
		pVal, ok := pInfo[key]
		if !ok || pVal == nil {
			continue
		}
		b, err := json.Marshal(pVal)
		if err != nil || len(bytes.TrimSpace(b)) <= 2 || string(bytes.TrimSpace(b)) == "null" {
			continue
		}
		if normProto == models.ProtocolVLESS {
			b = vpn.SyncVLESSParamsEngineProfile(b, srv)
		}
		return b, true
	}
	return nil, false
}

// refuseSupersededProxyProvisioning asks the store whether the setup attempt this call is
// made under still owns its order, and returns its refusal when it does not.
//
// Provisioning creates a remote client, which is the enrollment's own credential and not a
// backend effect: a client an attempt creates while another attempt takes the order is
// never enrolled, selected or withdrawn, because the enrollment write refuses the attempt.
// The ask is here so the ordinary superseded case does not touch the host at all.
func (h *Handlers) refuseSupersededProxyProvisioning(ctx context.Context) error {
	if h == nil || h.db == nil {
		return nil
	}
	return h.db.SetupAttemptAdmitsBackendMutation(ctx)
}
