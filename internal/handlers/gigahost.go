package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// GigahostOrderRecord is the persisted ledger row. The type lives in models
// because it is a persisted entity; the alias keeps the handler-side call sites
// and JSON contracts unchanged.
type GigahostOrderRecord = models.GigahostOrder

// OrderServerPayload defines the incoming payload for manual hourly VPS orders.
// DCID optionally pins one datacenter inside RegionID (see gigahost_placement.go).
type OrderServerPayload struct {
	PID            int     `json:"pid"`
	PriceID        int     `json:"price_id"`
	RegionID       int     `json:"region_id"`
	DCID           int     `json:"dc_id,omitempty"`
	OSID           int     `json:"os_id"`
	HourlyPriceNOK float64 `json:"hourly_price_nok"`
}

// validate rejects a payload the provider cannot be asked to fulfill.
//
// region_id is required even for a datacenter pin: the page posts to the panel, so
// region_id is the region the operator saw, the duplicate guard's key and the ledger
// field. Only the outbound provider body drops it for a pin
// (gigahost.OrderRequest.wireBody). The client-supplied hourly rate is not required:
// the provider catalog is the authoritative price.
func (p OrderServerPayload) validate() error {
	if p.PID <= 0 || p.PriceID <= 0 || p.RegionID <= 0 || p.OSID <= 0 {
		return errors.New("pid, price_id, region_id, os_id must be positive integers")
	}
	return nil
}

// SetGigahostClient allows injecting or replacing the Gigahost API client.
//
// A replaced client is a different provider account identity for this handler, so
// every retained display snapshot is dropped with it, and the catalog generation is
// advanced in the same step. An in-flight refresh that belongs to the previous
// client can then neither be joined by the replacement nor publish over it - not
// even while the replacement's table is still empty.
func (h *Handlers) SetGigahostClient(c gigahost.Client) {
	h.advanceGeneration(c)
}

// gigahostClientResolution is a resolved provider client plus the account
// identity it acts for.
//
// credential is the provider API key the client was built from, and it is empty
// for an explicitly injected client. It is carried out of resolution because the
// display cache is scoped per account; nothing that receives it may log, return,
// store or otherwise expose it.
//
// generation is the catalog client epoch this client was resolved under. Client and
// generation are read under one lock so a request can never act as one client while
// labeling its work with another client's epoch.
type gigahostClientResolution struct {
	client     gigahost.Client
	credential string
	generation uint64
}

// getGigahostClient resolves the client from the injected instance, request header,
// environment variable, or settings database.
func (h *Handlers) getGigahostClient(ctx context.Context, r *http.Request) (gigahost.Client, error) {
	resolved, err := h.resolveGigahostClient(ctx, r)
	if err != nil {
		return nil, err
	}
	return resolved.client, nil
}

// resolveGigahostClient resolves the provider client together with the account
// identity it acts for. See gigahostClientResolution.
func (h *Handlers) resolveGigahostClient(ctx context.Context, r *http.Request) (gigahostClientResolution, error) {
	h.gigahostMu.RLock()
	client := h.gigahostClient
	// Same critical section as the client read: a replacement swaps the client and
	// the epoch together under the write lock, so this pair is never mixed.
	generation := h.catalogCache().currentGeneration()
	h.gigahostMu.RUnlock()
	if client != nil {
		return gigahostClientResolution{client: client, generation: generation}, nil
	}

	apiKey := h.gigahostCredential(ctx, r)
	if apiKey == "" {
		return gigahostClientResolution{}, errors.New("gigahost api key not configured: set GIGAHOST_API_KEY, gigahost setting, or X-Gigahost-API-Key header")
	}

	// Build the client with one fixed-key timing record per provider call. The
	// record carries only closed-set labels, bounded phase offsets and an
	// outcome class - never a URL, host, id, header, body or error text - so
	// the operator log can be reduced to an allowlisted artifact.
	var onCall func(gigahost.CallTiming)
	if timingEnabled() {
		onCall = func(t gigahost.CallTiming) {
			slog.Info(gigahost.CallTimingMarker, gigahost.TimingRecord(t)...)
		}
	}

	built, err := gigahost.NewClient(gigahost.Config{
		APIKey: apiKey,
		OnCall: onCall,
	})
	if err != nil {
		return gigahostClientResolution{}, err
	}
	// The built client belongs to whatever client generation is current now. The
	// epoch is re-read here because building the client happens outside the lock and
	// a replacement may have raced it; reading it late keeps client and epoch
	// coherent, and the caller's own read then carries that paired identity.
	generation = h.catalogCache().currentGeneration()
	return gigahostClientResolution{client: built, credential: apiKey, generation: generation}, nil
}

// gigahostCredential resolves the provider API key from the request header, the
// environment or the settings database, in that precedence. It returns "" when
// none is configured.
func (h *Handlers) gigahostCredential(ctx context.Context, r *http.Request) string {
	var apiKey string
	if r != nil {
		apiKey = r.Header.Get("X-Gigahost-API-Key")
	}
	if apiKey == "" {
		apiKey = os.Getenv("GIGAHOST_API_KEY")
	}
	if apiKey == "" && h.db != nil {
		var cfg struct {
			APIKey string `json:"api_key"`
		}
		_ = h.db.GetSetting(ctx, "gigahost", &cfg)
		apiKey = cfg.APIKey
	}
	return apiKey
}

// timingEnabled reports whether provider call timing is switched on.
//
// Off by default: the record exists to diagnose a specific stall, and an
// operator turns it on deliberately for that run. Only the literal "1" enables
// it, so a stray non-empty value cannot silently start publishing records.
func timingEnabled() bool {
	return os.Getenv("GIGAHOST_CALL_TIMING") == "1"
}

// ensureGigahostOrdersTable creates or upgrades the gigahost_orders schema.
// The SQL lives in internal/database, which is the only package allowed to
// issue it.
func (h *Handlers) ensureGigahostOrdersTable(ctx context.Context) error {
	if h.db == nil {
		return nil
	}
	return h.db.EnsureGigahostOrdersSchema(ctx)
}

// saveGigahostOrder writes a new order record into the database.
func (h *Handlers) saveGigahostOrder(ctx context.Context, order *GigahostOrderRecord) error {
	if h.gigahostIntentHook != nil {
		h.gigahostIntentHook()
	}
	if h.db == nil {
		return nil
	}
	return h.db.InsertGigahostOrder(ctx, order)
}

// updateGigahostOrder updates order_id, server_id, status, and assigned_ip of an order.
func (h *Handlers) updateGigahostOrder(ctx context.Context, order *GigahostOrderRecord) error {
	if h.db == nil {
		return nil
	}
	return h.db.UpdateGigahostOrder(ctx, order)
}

// getGigahostOrders retrieves all orders from the database ordered by creation date descending.
func (h *Handlers) getGigahostOrders(ctx context.Context) ([]GigahostOrderRecord, error) {
	if h.db == nil {
		return []GigahostOrderRecord{}, nil
	}
	return h.db.ListGigahostOrders(ctx)
}

// loadSelectablePlans reads the provider catalog and its documented image
// catalog, then attaches to every plan the images that can actually be installed
// on it. Both reads are required: a plan is never published with a guessed or
// partial selection set, because an order built from one would be rejected by
// the provider after the money-moving request.
func (h *Handlers) loadSelectablePlans(ctx context.Context, client gigahost.Client) ([]gigahost.HourlyPlan, []gigahost.OperatingSystem, error) {
	plans, err := client.GetCatalog(ctx)
	if err != nil {
		return nil, nil, err
	}
	images, err := client.GetOperatingSystems(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read provider operating systems: %w", err)
	}
	for i := range plans {
		plans[i].OSOptions = plans[i].InstallableImages(images)
	}
	return plans, images, nil
}

// catalogEligibility derives the eligibility the provider exposes on the
// catalog itself: the first plan that carries a qualifying fact, else the
// client's own report. It is the catalog half of gigahost.HasEligibility.
func catalogEligibility(client gigahost.Client, catalogPlans []gigahost.HourlyPlan) gigahost.CatalogEligibility {
	var catalogElig gigahost.CatalogEligibility
	for _, p := range catalogPlans {
		if p.Eligibility.QualifiesArrears || p.Eligibility.CreditNOK > 0 {
			catalogElig = p.Eligibility
			break
		}
	}
	if catalogElig.QualifiesArrears || catalogElig.CreditNOK > 0 {
		return catalogElig
	}
	if ce, ok := client.(interface {
		GetCatalogEligibility() gigahost.CatalogEligibility
	}); ok {
		return ce.GetCatalogEligibility()
	}
	return catalogElig
}

// verifyAccountEligibility decides whether the account may order an hourly
// server, and returns the catalog it fetched.
//
// The catalog is fetched first because it is needed for the rest of the order
// path anyway, and because the provider documents the same eligibility facts on
// it (qualifies_arrears, credit_nok) that GET /account is consulted for.
// gigahost.HasEligibility is an OR with no deny branch, so the account can only
// ever ADD eligibility: when the catalog already qualifies, consulting the
// account cannot change the decision and is skipped. That removes a provider
// round-trip which has been observed to stall; it does not fix a general
// network fault and it does not explain the historical timeout.
//
// When the catalog does NOT qualify the account is still consulted, with the
// same outcomes as before: a failed call is account_check_failed (fail closed,
// no order) and a reaching call with no credit is ErrInsufficientCredit. No
// credit guard is removed.
//
// It also reports the provider account this credential acts for, which the purchase
// writer records as the order's owner. Unknown ownership is a fail-safe value: a
// provider that does not name its account yields "", the row is then recorded with no
// owner, and no later inventory read may judge it.
func (h *Handlers) verifyAccountEligibility(ctx context.Context, client gigahost.Client) ([]gigahost.HourlyPlan, string, error) {
	catalogPlans, _, catErr := h.loadSelectablePlans(ctx, client)
	if catErr != nil {
		return nil, "", fmt.Errorf("catalog_check_failed: %w", catErr)
	}

	catalog := &gigahost.Catalog{
		Plans:       catalogPlans,
		Eligibility: catalogEligibility(client, catalogPlans),
	}
	// Catalog-only decision: the account is nil here precisely to prove the
	// skip took effect. HasEligibility(account, catalog) can never be false for
	// a qualifying catalog, so this is equivalent to consulting the account.
	if gigahost.HasEligibility(nil, catalog) {
		// The eligibility answer did not need the account, but the order's owner does:
		// it is a different question from whether the account may buy, and a purchase
		// recorded without it could never be judged by an inventory read.
		//
		// The read is bounded by the caller's context and never fails the purchase.
		// Refusing to sell a server because the provider would not restate its own
		// identity would trade a costly read for a lost sale, so an unanswered identity
		// is recorded as unknown ownership: the order is kept and managed, and the only
		// thing it loses is automatic retirement, which an administrator can restore
		// through the association action.
		return catalogPlans, h.gigahostCredentialAccount(ctx, client), nil
	}

	account, accErr := client.GetAccount(ctx)
	if accErr != nil {
		return nil, "", fmt.Errorf("account_check_failed: %w", accErr)
	}
	if !gigahost.HasEligibility(account, catalog) {
		return nil, "", gigahost.ErrInsufficientCredit
	}
	return catalogPlans, gigahostAccountIdentity(account), nil
}

func (h *Handlers) handleEligibilityError(w http.ResponseWriter, err error) {
	h.JSONError(w, eligibilityErrorStatus(err), eligibilityErrorCode(err), eligibilityErrorDetail(err))
}

// eligibilityErrorStatus maps an eligibility failure to its HTTP status, so the
// admission cooldown can classify it without duplicating the mapping.
func eligibilityErrorStatus(err error) int {
	if errors.Is(err, gigahost.ErrInsufficientCredit) {
		return http.StatusPaymentRequired
	}
	return http.StatusBadGateway
}

// eligibilityErrorCode is the machine-readable error code for the response.
func eligibilityErrorCode(err error) string {
	if errors.Is(err, gigahost.ErrInsufficientCredit) {
		return "insufficient_credit"
	}
	if strings.HasPrefix(err.Error(), "account_check_failed:") {
		return "account_check_failed"
	}
	return "catalog_check_failed"
}

// eligibilityErrorDetail is the human-readable explanation.
func eligibilityErrorDetail(err error) string {
	if errors.Is(err, gigahost.ErrInsufficientCredit) {
		return "Gigahost account has insufficient credit or zero balance"
	}
	if strings.HasPrefix(err.Error(), "account_check_failed:") {
		return fmt.Sprintf("Failed to check account eligibility: %v", err)
	}
	return fmt.Sprintf("Failed to fetch catalog: %v", err)
}

// handleCatalogCheckError maps a catalog/plan validation failure to the
// handler's HTTP contract. Every branch here is about what the provider
// catalog says about the requested plan, never about a spending decision.
func (h *Handlers) handleCatalogCheckError(w http.ResponseWriter, err error) {
	if strings.HasPrefix(err.Error(), "invalid_plan:") {
		h.JSONError(w, http.StatusBadRequest, "invalid_plan", strings.TrimPrefix(err.Error(), "invalid_plan: "))
	} else {
		h.JSONError(w, http.StatusBadGateway, "catalog_check_failed", err.Error())
	}
}

// orderPriceIdentity is the price contract persisted for a new order.
type orderPriceIdentity struct {
	priceID       int
	hourlyNOK     float64
	monthlyCapNOK float64
	currency      string
}

// resolveOrderPriceIdentity picks the catalog row the admin selected and keeps
// every price fact it carries: the price id (order-time selection key, never
// returned by the provider afterwards), the monthly cap (the authoritative
// monthly commitment), the hourly rate and the currency. A field the catalog
// does not carry stays zero, which the budget reads as "not recorded".
func resolveOrderPriceIdentity(catalogPlans []gigahost.HourlyPlan, req OrderServerPayload) orderPriceIdentity {
	id := orderPriceIdentity{priceID: req.PriceID, hourlyNOK: resolveAuthoritativeHourlyRate(catalogPlans, req)}
	for _, p := range catalogPlans {
		if p.ProductID != req.PID || (req.PriceID != 0 && p.PriceID != req.PriceID) {
			continue
		}
		if p.PriceID > 0 {
			id.priceID = p.PriceID
		}
		if p.MonthlyCeiling > 0 {
			id.monthlyCapNOK = p.MonthlyCeiling
		}
		if p.Currency != "" {
			id.currency = p.Currency
		}
		return id
	}
	return id
}

func resolveAuthoritativeHourlyRate(catalogPlans []gigahost.HourlyPlan, req OrderServerPayload) float64 {
	for _, p := range catalogPlans {
		if p.ProductID == req.PID && (req.PriceID == 0 || p.PriceID == req.PriceID) {
			if p.HourlyRateNOK > 0 {
				return p.HourlyRateNOK
			} else if p.MonthlyCeiling > 0 {
				return p.MonthlyCeiling / 720
			}
			break
		}
	}
	if req.HourlyPriceNOK > 0 {
		return req.HourlyPriceNOK
	}
	return 0
}

// GigahostOrderHandler handles POST /api/admin/hosting/gigahost/order.
// Verifies account credit, safely dispatches an hourly VPS order, and records the deployment job.
func (h *Handlers) GigahostOrderHandler(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSession(r.Context())
	if sess == nil || sess.Role != models.RoleAdmin {
		h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
		return
	}

	req, client, ok := h.orderRequestAndClient(w, r)
	if !ok {
		return
	}

	// Repeated rejected attempts are suppressed here, before any provider read:
	// an admin who just hit a persistent rejection gains nothing from re-running
	// the catalog/account/inventory sequence, and the provider is already the
	// suspect. This is a retry suppression, not a cached decision - nothing about
	// eligibility or price is remembered.
	//
	// The reservation is taken ATOMICALLY with the check, before any provider
	// I/O, so concurrent requests from one admin cannot all slip through while
	// the first is blocked on the network. It is released on every terminal path
	// below; no mutex is held across a provider call.
	adminID := sess.UserID
	token, _, _, admitted := h.admitToken(adminID)
	if !admitted {
		h.suppressionWriting(w, adminID)
		return
	}

	// The reservation must survive a panic: the middleware recovers, but a slot
	// left set would lock this admin out until restart. releaseToken is
	// generation-safe - a late call from this attempt cannot clear a later
	// attempt's ownership - so the deferred net and the explicit releases below
	// cannot interfere with each other.
	failureKind := failureProviderError
	releaseOnAbort := func(kind string) {
		h.releaseToken(adminID, token, kind)
	}
	defer func() { releaseOnAbort(failureKind) }()

	catalogPlans, purchaseAccount, handled, admissionFailure := h.orderEligibilityAdmission(r.Context(), w, client, req)
	if handled {
		releaseOnAbort(admissionFailure)
		return
	}

	// 3-4. Serialize the duplicate check together with the durable intent that makes
	// its decision visible to later attempts. The check and the intent write are ONE
	// critical section on purpose: releasing the lock between them let a second
	// request find no durable intent and purchase as well (CI run 42576536602).
	// The lock is dropped before the provider call, so no network I/O runs under it
	// and a genuinely different purchase is not blocked behind this one.
	orderRecord, unlockPurchase, gated := h.beginPurchaseWithIntent(r.Context(), w, client, req, catalogPlans, purchaseAccount, releaseOnAbort)
	if !gated {
		return
	}

	orderResp, orderErr := h.dispatchOrderPurchase(r.Context(), client, req, orderRecord)
	unlockPurchase()

	if orderRecord == nil {
		h.JSONError(w, http.StatusInternalServerError, "db_update_failed",
			"The order was placed but its record could not be updated; the durable intent remains and blocks a retry")
		return
	}

	// The purchase cycle is finished; release the reservation on every remaining
	// outcome (partial, uncertain, failed, or success). A purchase failure arms
	// the cooldown; a success clears it.
	failureKind = failureKindFor(0, orderErr)
	releaseOnAbort(failureKind)

	h.respondToOrderOutcome(w, orderRecord, orderResp, orderErr)
}

// respondUnresolvedDuplicate refuses a second purchase while a prior attempt's
// outcome is still unknown, and shows the admin which order blocks them.
func (h *Handlers) respondUnresolvedDuplicate(w http.ResponseWriter, unresolved *GigahostOrderRecord) {
	h.JSON(w, http.StatusAccepted, map[string]any{
		"status":  "unknown",
		"message": "Prior purchase order is pending reconciliation; refusing duplicate purchase until resolved",
		"order":   unresolved,
	})
}

// respondToOrderOutcome writes the response for a completed purchase attempt.
//
// The three interesting outcomes are ordered by how much is known: a partial
// order has a real id and a known message, an uncertain outcome is explicitly
// NOT retryable (it is reported as unknown so a second purchase cannot be
// guessed into existence), and anything else is a plain provider failure. A
// success whose provider response carries no usable id is treated as uncertain
// for the same reason.
func (h *Handlers) respondToOrderOutcome(
	w http.ResponseWriter, orderRecord *GigahostOrderRecord, orderResp *gigahost.OrderResponse, orderErr error,
) {
	unknownBody := map[string]any{
		"status":  "unknown",
		"message": "Order request outcome uncertain; marked unknown to prevent accidental duplicate purchases",
		"order":   orderRecord,
	}

	if orderErr != nil {
		var partialErr *gigahost.OrderPartialError
		if errors.As(orderErr, &partialErr) {
			h.JSON(w, http.StatusPaymentRequired, map[string]any{
				"status":   orderRecord.Status,
				"message":  partialErr.Message,
				"order_id": orderRecord.OrderID,
				"order":    orderRecord,
			})
			return
		}
		if writePrePurchaseRefusal(w, orderErr, h) {
			return
		}
		var uncertainErr *gigahost.OrderUncertainError
		if errors.As(orderErr, &uncertainErr) || orderOutcomeUnknown(orderResp) {
			h.JSON(w, http.StatusAccepted, unknownBody)
			return
		}
		h.JSONError(w, http.StatusBadGateway, "order_failed", orderErr.Error())
		return
	}

	if orderOutcomeUnknown(orderResp) {
		h.JSON(w, http.StatusAccepted, unknownBody)
		return
	}

	h.JSONOK(w, map[string]any{
		"order":   orderRecord,
		"message": orderResp.Message,
	})
}

// orderOutcomeUnknown reports whether a provider order response fails to
// identify what was ordered, which makes the outcome unsafe to retry.
func orderOutcomeUnknown(resp *gigahost.OrderResponse) bool {
	return resp == nil || resp.Status == gigahost.StatusUnknown || resp.OrderID == ""
}

// beginPurchaseWithIntent is the atomic duplicate-decision-plus-intent step.
//
// Invariant: for one logical purchase, the "no unresolved prior order" decision and
// the durable intent row that makes that decision visible to later checks are ONE
// critical section, and the provider purchase cannot begin until that row is
// committed. Splitting them is a real duplicate-purchase defect: a second request
// that takes the lock in the gap sees an empty ledger and purchases too (observed
// in CI run 42576536602 as two provider order calls for five identical requests).
//
// The lock is released before the caller dispatches the purchase. Holding it across
// the provider call would also be correct for duplicate safety, but it would
// serialize every Gigahost purchase in the process (including genuinely different
// plans and regions) and put network I/O under a mutex. The returned unlock is
// idempotent so the caller can call it once, unconditionally, after dispatch.
//
// gated=false means the request was already answered (a refusal was written) and
// the caller must return without purchasing.
func (h *Handlers) beginPurchaseWithIntent(
	ctx context.Context,
	w http.ResponseWriter,
	client gigahost.Client,
	req OrderServerPayload,
	catalogPlans []gigahost.HourlyPlan,
	purchaseAccount string,
	releaseOnAbort func(string),
) (orderRecord *GigahostOrderRecord, unlock func(), gated bool) {
	h.purchaseMu.Lock()
	locked := true
	unlock = func() {
		if locked {
			locked = false
			h.purchaseMu.Unlock()
		}
	}

	unresolved, reconcileErr := h.reconcilePendingUnknownOrders(ctx, client, req)
	if reconcileErr != nil {
		unlock()
		releaseOnAbort(failureProviderError)
		h.JSONError(w, http.StatusServiceUnavailable, "reconciliation_failed", reconcileErr.Error())
		return nil, nil, false
	}
	if unresolved != nil {
		unlock()
		releaseOnAbort("")
		h.respondUnresolvedDuplicate(w, unresolved)
		return nil, nil, false
	}

	// The intent is written INSIDE the lock, so the duplicate decision above becomes
	// visible to the next attempt the moment the lock is released.
	record, ok := h.persistOrderIntent(ctx, req, catalogPlans, purchaseAccount)
	if !ok {
		unlock()
		releaseOnAbort(failureProviderError)
		h.JSONError(w, http.StatusInternalServerError, "db_error",
			"Failed to persist the order intent; no purchase was attempted")
		return nil, nil, false
	}
	return record, unlock, true
}

// dispatchOrderPurchase sends the one authorized hourly order and records the
// provider answer.
func (h *Handlers) dispatchOrderPurchase(
	ctx context.Context, client gigahost.Client, req OrderServerPayload, orderRecord *GigahostOrderRecord,
) (*gigahost.OrderResponse, error) {
	// The managed SSH key is registered and proven before the order is sent, and the
	// failure is reported as a refusal, so a credential problem costs zero purchases.
	sshKeyIDs, credErr := h.prepareOrderSSHCredential(ctx, client, orderRecord)
	if credErr != nil {
		record, _, refusalErr, _ := h.refuseBeforePurchase(ctx, orderRecord, credErr)
		_ = record
		return nil, refusalErr
	}

	orderResp, orderErr := client.OrderServerSafe(ctx, gigahost.OrderRequest{
		PID:           req.PID,
		PriceID:       req.PriceID,
		RegionID:      req.RegionID,
		DCID:          req.DCID,
		OSID:          req.OSID,
		BillingPeriod: gigahost.BillingPeriodHourly,
		Quantity:      1,
		SSHKeys:       []int64{sshKeyIDs},
	})

	// The record update must survive client cancellation: the purchase already
	// happened, and an unrecorded purchase is the duplicate hazard.
	updateCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	applyOrderResponseToRecord(orderRecord, orderResp, orderErr)
	if updateErr := h.updateGigahostOrder(updateCtx, orderRecord); updateErr != nil {
		slog.Warn("Could not record Gigahost order result", "order_id", orderRecord.OrderID, "err", updateErr)
	} else {
		h.publishOrderAccepted(updateCtx, orderRecord)
	}
	return orderResp, orderErr
}

// orderRequestAndClient decodes and validates the order payload and resolves the
// provider client. It reports ok=false after writing the refusal, so the caller
// returns without repeating the error mapping.
func (h *Handlers) orderRequestAndClient(w http.ResponseWriter, r *http.Request) (OrderServerPayload, gigahost.Client, bool) {
	var req OrderServerPayload
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return req, nil, false
	}
	if err := req.validate(); err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_params", err.Error())
		return req, nil, false
	}
	client, err := h.getGigahostClient(r.Context(), r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "unconfigured", err.Error())
		return req, nil, false
	}
	return req, client, true
}

// catalogPlanFor returns the catalog row the request selected, or nil when the
// provider catalog does not carry that product/price pair.
func catalogPlanFor(catalog []gigahost.HourlyPlan, req OrderServerPayload) *gigahost.HourlyPlan {
	for i := range catalog {
		if catalog[i].ProductID == req.PID && (req.PriceID == 0 || catalog[i].PriceID == req.PriceID) {
			return &catalog[i]
		}
	}
	return nil
}

//nolint:misspell // "cancelled" matches documented provider status and test assertions
const statusCancelled = "cancelled"

func validateOrderAgainstCatalog(catalog []gigahost.HourlyPlan, req OrderServerPayload) error {
	if len(catalog) == 0 {
		return fmt.Errorf("invalid_plan: no available plans in catalog")
	}
	matchedPlan := catalogPlanFor(catalog, req)
	if matchedPlan == nil {
		return fmt.Errorf("invalid_plan: plan %d (price %d) not found in provider catalog", req.PID, req.PriceID)
	}
	if !matchedPlan.HasStock() {
		return fmt.Errorf("invalid_plan: plan %d is out of stock", req.PID)
	}

	// A plan the provider prices at zero would be ordered without an
	// authoritative rate, so ordering stays refused. This is a price-integrity
	// check on the provider catalog entry, not a spending ceiling: nothing
	// compares the plan against a configured amount any more. It is evaluated on
	// the plan alone, before the selection checks, so the operator is told the
	// real reason a plan cannot be ordered at all.
	if matchedPlan.MonthlyCeiling <= 0 && matchedPlan.HourlyRateNOK <= 0 {
		return fmt.Errorf("invalid_plan: plan %d has zero or negative price in provider catalog", req.PID)
	}

	// Placement before the region summary: for a pin the datacenter reason is accurate.
	if err := validatePlanPlacement(matchedPlan, req); err != nil {
		return err
	}
	if err := validatePlanRegion(matchedPlan, req); err != nil {
		return err
	}
	if err := validatePlanOS(matchedPlan, req); err != nil {
		return err
	}
	return nil
}

// validatePlanRegion requires the selected region to be one the plan documents
// and to have capacity right now. A region the catalog reported without a stock
// fact is accepted (the provider documents dc_stock as optional), but a region
// the provider marked sold out is refused here rather than by a failed purchase.
func validatePlanRegion(plan *gigahost.HourlyPlan, req OrderServerPayload) error {
	if len(plan.Regions) == 0 {
		return fmt.Errorf("invalid_plan: plan %d has no available regions in catalog", req.PID)
	}
	for _, r := range plan.Regions {
		if r.ID != req.RegionID {
			continue
		}
		if !r.Sellable() {
			return fmt.Errorf("invalid_plan: region %d is not available for plan %d", req.RegionID, req.PID)
		}
		return nil
	}
	return fmt.Errorf("invalid_plan: region %d is not available for plan %d", req.RegionID, req.PID)
}

// validatePlanOS requires the selected image to be one the provider catalog
// actually returned for this plan. A stale or tampered os_id therefore fails
// before any purchase request is built, instead of ordering an image the
// provider would reject — or silently swapping in a different one.
func validatePlanOS(plan *gigahost.HourlyPlan, req OrderServerPayload) error {
	if len(plan.OSOptions) == 0 {
		return fmt.Errorf("invalid_plan: plan %d has no installable operating systems in provider catalog", req.PID)
	}
	for _, image := range plan.OSOptions {
		if image.OSID == req.OSID {
			return nil
		}
	}
	return fmt.Errorf("invalid_plan: operating system %d is not available for plan %d", req.OSID, req.PID)
}

func isPendingOrInFlight(status string) bool {
	switch strings.ToLower(status) {
	case "pending_order", gigahost.StatusUnknown, gigahost.StatusWaiting, "pending_payment",
		gigahost.StatusPending, gigahost.StatusDeploying, gigahost.StatusInstalling:
		return true
	default:
		return false
	}
}

func (h *Handlers) reconcileSingleOrder(ctx context.Context, client gigahost.Client, order *GigahostOrderRecord, servers []gigahost.ServerInfo) {
	matched := false
	for _, s := range servers {
		if s.OrderID != "" && s.OrderID == order.OrderID {
			if s.ID > 0 {
				order.ServerID = s.ID
			}
			if ip := s.GetIP(); ip != "" {
				order.AssignedIP = ip
			}
			matched = true
			break
		}
	}
	if order.OrderID != "" && !strings.HasPrefix(order.OrderID, "intent_") && !strings.HasPrefix(order.OrderID, "unknown_") {
		statusResp, err := client.GetDeployStatus(ctx, order.OrderID)
		if err == nil && statusResp != nil && statusResp.Status != "" {
			order.Status = statusResp.Status
			if statusResp.ServerID > 0 {
				order.ServerID = statusResp.ServerID
			}
			if ip := statusResp.GetIP(); ip != "" {
				order.AssignedIP = ip
			}
		} else if matched {
			for _, s := range servers {
				if s.OrderID != "" && s.OrderID == order.OrderID {
					if s.Status == gigahost.StatusReady {
						order.Status = gigahost.StatusReady
					}
					break
				}
			}
		}
		_ = h.updateGigahostOrder(ctx, order)
	} else if matched {
		_ = h.updateGigahostOrder(ctx, order)
	}
}

func (h *Handlers) reconcilePendingUnknownOrders(ctx context.Context, client gigahost.Client, req OrderServerPayload) (*GigahostOrderRecord, error) {
	existingOrders, err := h.getGigahostOrders(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read local orders: %w", err)
	}
	var servers []gigahost.ServerInfo
	var checkErr error
	checkedServers := false

	for i := range existingOrders {
		if !isPendingOrInFlight(existingOrders[i].Status) {
			continue
		}
		if !checkedServers {
			servers, checkErr = client.GetServers(ctx)
			if checkErr != nil {
				return nil, fmt.Errorf("cannot verify provider inventory while order %s is unresolved: %w", existingOrders[i].OrderID, checkErr)
			}
			checkedServers = true
		}
		h.reconcileSingleOrder(ctx, client, &existingOrders[i], servers)

		if isPendingOrInFlight(existingOrders[i].Status) && existingOrders[i].PlanID == req.PID && existingOrders[i].RegionID == req.RegionID {
			return &existingOrders[i], nil
		}
	}
	return nil, nil
}

func applyOrderResponseToRecord(orderRecord *GigahostOrderRecord, orderResp *gigahost.OrderResponse, orderErr error) {
	if orderResp != nil {
		if orderResp.OrderID != "" {
			orderRecord.OrderID = orderResp.OrderID
		}
		if orderResp.ServerID > 0 {
			orderRecord.ServerID = orderResp.ServerID
		}
		if orderResp.Status != "" {
			orderRecord.Status = orderResp.Status
		}
		// The provider's own order-time contract outranks the catalog row the
		// order was placed with: it is what this specific order was billed.
		// Only a real value replaces the catalog estimate; an absent field
		// leaves the catalog-derived value in place.
		if orderResp.MonthlyCap > 0 {
			orderRecord.MonthlyCapNOK = orderResp.MonthlyCap
		}
		if orderResp.RateHourly > 0 {
			orderRecord.HourlyPriceNOK = orderResp.RateHourly
		}
		if orderResp.Currency != "" {
			orderRecord.Currency = orderResp.Currency
		}
	}
	var partialErr *gigahost.OrderPartialError
	if errors.As(orderErr, &partialErr) {
		if firstID := partialErr.FirstOrderID(); firstID != "" {
			orderRecord.OrderID = firstID
		}
		orderRecord.Status = gigahost.StatusWaiting
		return
	}
	var uncertainErr *gigahost.OrderUncertainError
	if errors.As(orderErr, &uncertainErr) || (orderResp != nil && (orderResp.Status == gigahost.StatusUnknown || orderResp.OrderID == "")) {
		orderRecord.Status = gigahost.StatusUnknown
		return
	}
	if orderErr != nil {
		if orderRecord.Status == "pending_order" {
			orderRecord.Status = gigahost.StatusFailed
		}
	}
	if orderRecord.Status == "pending_order" {
		orderRecord.Status = gigahost.StatusPending
	}
}

// publishOrderAccepted records the provider's confirmed acceptance at the
// durable order boundary. The stable event key makes a repeated response one
// history entry, and the event is informational: acceptance is not provider
// readiness, backend health or a completed setup.
func (h *Handlers) publishOrderAccepted(ctx context.Context, order *GigahostOrderRecord) {
	if h.notificationSvc == nil || !confirmedOrderAccepted(order) {
		return
	}
	_, err := h.notificationSvc.Publish(ctx, models.NotificationEvent{
		EventKey:   "order.accepted:" + order.OrderID,
		IncidentID: "order:" + order.OrderID,
		Category:   models.NotificationCategoryProvisioning,
		Severity:   models.NotificationSeverityInfo,
		Type:       "order.accepted",
		EntityType: "order",
		EntityID:   order.OrderID,
		Transition: "accepted",
		Summary:    "Gigahost order accepted",
		Detail:     "The provider confirmed the VPS order. Provider acceptance is not backend health or a completed setup.",
		Evidence:   "provider order response recorded in the order ledger",
		OccurredAt: time.Now(),
	})
	if err != nil {
		slog.Warn("Could not record Gigahost order acceptance notification", "order_id", order.OrderID, "err", err)
	}
}

func confirmedOrderAccepted(order *GigahostOrderRecord) bool {
	if order == nil || strings.TrimSpace(order.OrderID) == "" || strings.HasPrefix(order.OrderID, "intent_") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(order.Status)) {
	case "", "pending_order", "failed", "unknown", statusCancelled, "canceled", "deleted", "terminated":
		return false
	default:
		return true
	}
}

func isTerminalStatus(status string) bool {
	s := strings.ToLower(status)
	switch {
	case s == gigahost.StatusFailed || s == "deleted" || s == "terminated":
		return true
	case strings.HasPrefix(s, "cancel"):
		return true
	default:
		return false
	}
}

// GigahostOrdersHandler handles GET /api/admin/hosting/gigahost/orders.
// Lists persistent order history and refreshes status for active/pending jobs.
//
// Each order carries a provider observation alongside its row: the row is the
// panel's copy of the last answer and is served whether or not the provider could
// be reached, so a 200 here does not mean the provider was read. The observation
// says which it was, per order, without changing the rows themselves.
//
// The response also carries the panel's own durable existence record per order
// (provider_absent_orders). That fact is written by the inventory reconciliation and
// is served here so a row's deleted presentation does not depend on the per-order
// deploy read succeeding: an order the panel has recorded as gone keeps its ending
// even when that second request fails.
//
// Finally, every row states whether the panel holds a server for that order
// (panel_server). Registration is decided here from the records that own it - the servers
// table, the onboarding journal's ledger mirror and the saved approval's journal - so no
// consumer has to infer it from a payload that does not reliably carry it. See
// gigahost_order_panel_server.go.
func (h *Handlers) GigahostOrdersHandler(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSession(r.Context())
	if sess == nil || sess.Role != models.RoleAdmin {
		h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
		return
	}

	orders, err := h.getGigahostOrders(r.Context())
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	// The server read is what can say which provider account an order belongs to when
	// the order registered a panel server, so it is part of attributing the inventory
	// answer below. A failed read is not fatal to the page: the association stays
	// unknown for those rows, and an unknown association never justifies absence.
	// It is also the record that owns whether a server exists for an order, which is why
	// its failure is reported per row below rather than silently absorbed.
	panelServers, serversErr := h.db.GetAllServers(r.Context())
	// A saved approval journals the panel server its job registered. The ledger mirror is
	// written best-effort and can fail after the install was durably admitted, so this read is
	// what makes that state registrable at all.
	intents, intentsErr := h.ListGigahostSetupIntents(r.Context())

	observations := h.gigahostListObservations(r.Context(), r, orders, panelServers)
	absence := h.gigahostOrderAbsenceMarks(r.Context(), orders)
	// Which orders the panel cannot decide existence for, because nobody has stated
	// which account owns them. Additive metadata: a consumer that ignores it sees the
	// previous response, and a consumer that reads it can say the limit out loud
	// instead of presenting an unjudged order as a confirmed live one.
	ownership := gigahostOrderOwnershipMarks(orders)
	// Whether a panel server exists for each order, decided here from the records that own the
	// fact. The page reads this instead of inferring it from what its own reads happen to carry -
	// see gigahost_order_panel_server.go. Built after the observation pass, so a row the pass
	// just refreshed is classified from what was recorded.
	rows := gigahostOrderRowsWithPanelServer(orders, panelServers, intents, serversErr == nil, intentsErr == nil)

	h.JSONOK(w, map[string]any{
		"orders":                  rows,
		"count":                   len(rows),
		"provider_observations":   observations,
		"provider_absent_orders":  absence,
		"provider_unknown_owners": ownership,
	})
}
