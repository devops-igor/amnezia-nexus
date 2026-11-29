package handlers

// The provider account a client acts for, and how it is recorded.
//
// A successful inventory read enumerates one account, so absence may only be
// recorded for rows provisioned under that account. These helpers produce the
// account identity and never touch the credential: the API key, any secret and
// every request header stay out of the stored value.

import (
	"context"
	"log/slog"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// gigahostAccountIdentity returns the account identifier of a provider account
// read.
//
// The customer id is preferred because it is the identifier the provider also
// reports per server, so an inventory answer and a row association are comparable.
// The account id is the fallback for responses that carry only that. An empty
// result means the provider did not name the account: every caller must treat
// that as unknown rather than as a match, because an unknown association may never
// justify a durable absence.
func gigahostAccountIdentity(account *gigahost.AccountInfo) string {
	if account == nil {
		return ""
	}
	if custID := strings.TrimSpace(account.CustID); custID != "" {
		return custID
	}
	return strings.TrimSpace(account.ID)
}

// gigahostCredentialAccount resolves the provider account a client acts for, for the
// purpose of recording it on a purchase the eligibility gate did not need to read.
//
// It is best effort by design and never fails the purchase. This is an attribution step:
// a provider that cannot answer its own identity leaves the order recorded with an unknown
// owner, which keeps the order managed and out of every existence decision. The purchase is
// never blocked by it, and the failure is not silent - the row carries the empty owner the
// association action and the deployment card both key on.
func (h *Handlers) gigahostCredentialAccount(ctx context.Context, client gigahost.Client) string {
	if client == nil {
		return ""
	}
	account, err := client.GetAccount(ctx)
	if err != nil {
		slog.Info("Provider account identity unavailable at purchase; the order will record an unknown owner",
			"provider", gigahostInventoryProvider)
		return ""
	}
	return gigahostAccountIdentity(account)
}

// gigahostServerAccount returns the account the provider says owns one of its
// servers, or "" when the provider does not say.
//
// This is the association a registration records, and it is deliberately a read of
// the provisioning's own server rather than of the configured account: the answer
// belongs to that server. A key whose visibility does not cover the server is
// refused, so the association stays unknown instead of borrowing whichever account
// happens to be configured at registration time.
func (h *Handlers) gigahostServerAccount(ctx context.Context, client gigahost.Client, providerServerID int64) string {
	if client == nil || providerServerID <= 0 {
		return ""
	}
	server, err := client.GetServer(ctx, providerServerID)
	if err != nil || server == nil {
		return ""
	}
	return strings.TrimSpace(server.CustID.String())
}
