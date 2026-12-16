package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// Outcome describes the scan as a whole, separately from individual candidates.
type Outcome string

const (
	OutcomeMeasured           Outcome = "measured"
	OutcomeUnavailable        Outcome = "unavailable"
	OutcomePartial            Outcome = "partial"
	OutcomeNoCompatibleTarget Outcome = "no-compatible-target"
	OutcomeFailed             Outcome = "failed"
)

// ScanResult contains diagnostic and compatibility information for a candidate domain.
//
// Presence is explicit: NegotiationMeasured says whether a TLS handshake
// completed, and only then are TLS13/X25519/ALPN/ALPNH2 observations (including
// an observed false). RTTMS is a pointer so an observed 0 ms stays distinct from
// a duration that was not measured; for native deployment-host measurement it
// is the sum of the representative address's native connect_ms and tls_ms, never
// a tunneled total. SampleCount is the number of probe attempts actually
// performed for this candidate across its tested addresses; it is absent when
// the candidate was never probed. Addresses carries one native observation per
// tested address, and UnsupportedFamilies names resolver- or host-level family
// gaps instead of reporting them as probe failures.
type ScanResult struct {
	cause               error
	Domain              string `json:"domain"`
	Country             string `json:"country,omitempty"`
	ASN                 uint32 `json:"asn,omitempty"`
	RTTMS               *int64 `json:"rtt_ms,omitempty"`
	TLS13               bool   `json:"tls13"`
	Curve               string `json:"curve,omitempty"`
	X25519              bool   `json:"x25519"`
	ALPN                string `json:"alpn,omitempty"`
	ALPNH2              bool   `json:"alpn_h2"`
	NegotiationMeasured bool   `json:"negotiation_measured"`
	// CurveIncompatible is a conclusive X25519 rejection measured by a
	// completed negotiation; CurveInconclusive records that a completed
	// handshake could not confirm X25519. Generic peer alerts never set
	// CurveIncompatible.
	CurveIncompatible   bool                 `json:"curve_incompatible,omitempty"`
	CurveInconclusive   bool                 `json:"curve_inconclusive,omitempty"`
	PassedGeoFilter     bool                 `json:"passed_geo_filter"`
	ProximityScore      int                  `json:"proximity_score,omitempty"`
	SampleCount         int                  `json:"sample_count,omitempty"`
	Status              string               `json:"status"` // "ok", "rejected_geo_mismatch", "tls_failed", "dns_failed", "rejected_destination", "family_unsupported", "measurement_unavailable", "canceled"
	Reason              string               `json:"reason,omitempty"`
	Addresses           []AddressMeasurement `json:"addresses,omitempty"`
	UnsupportedFamilies []string             `json:"unsupported_families,omitempty"`
}

// ScanReport encapsulates scan results against a target server.
//
// ScopeDeploymentHost means DNS resolution, TCP connect and the TLS handshake
// were observed on the deployment host itself. Each AddressMeasurement carries
// its own server-side timestamp and native connect/TLS durations.
type ScanReport struct {
	Outcome       Outcome      `json:"outcome"`
	Reason        string       `json:"reason,omitempty"`
	Scope         string       `json:"scope,omitempty"`
	ScannedAt     time.Time    `json:"scanned_at,omitzero"`
	ServerIP      string       `json:"server_ip,omitempty"`
	ServerCountry string       `json:"server_country,omitempty"`
	ServerASN     uint32       `json:"server_asn,omitempty"`
	Results       []ScanResult `json:"results"`
}

// ScannerOptions configures the worker pool and candidate selection.
//
//nolint:revive
type ScannerOptions struct {
	Concurrency int
	Timeout     time.Duration
	Inventory   TargetInventory
	Excluded    []netip.Prefix
	GeoDB       *geodb.GeoDB
	// Deployment is the one bounded server-side validation path. A nil value
	// means unavailable; there is no panel-side fallback.
	Deployment DeploymentProbe
}

// calculateProximityScore ranks candidate domains by locality, treating Anycast CDNs as graceful fallback.
func calculateProximityScore(serverCountry string, serverASN uint32, candCountry string, candASN uint32) int {
	isCDN := geodb.IsMultiRegionCDNASN(candASN)
	sameASN := serverASN > 0 && candASN > 0 && serverASN == candASN
	sameCountry := serverCountry != "" && candCountry != "" && serverCountry == candCountry

	switch {
	case sameASN && sameCountry:
		return 100 // Same-ASN and same-country: optimal proximity
	case sameASN:
		return 90 // Same-ASN
	case sameCountry && !isCDN:
		return 80 // Same country local domain (non-CDN)
	case sameCountry && isCDN:
		return 60 // Same country CDN edge
	case isCDN:
		return 40 // Multi-region Anycast CDN fallback
	default:
		return 20 // Other allowed fallback
	}
}

// ScanSNI measures admitted candidates from the deployment environment. No
// deployment probe means unavailable, never an implicit panel-side measurement.
func ScanSNI(ctx context.Context, serverIP netip.Addr, opts ScannerOptions) (*ScanReport, error) {
	if opts.Inventory.Empty() || opts.Deployment == nil {
		return &ScanReport{Outcome: OutcomeUnavailable, Results: []ScanResult{}}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if !serverIP.IsValid() {
		return nil, errors.New("missing measurement server address")
	}
	if err := prepareScannerOptions(&opts); err != nil {
		return nil, err
	}
	results, err := probeCandidates(ctx, serverIP.Unmap(), opts)
	if err != nil {
		return nil, err
	}
	serverASN, serverCountry, _ := opts.GeoDB.Lookup(serverIP.AsSlice())
	RankScanResults(results)
	return &ScanReport{
		Outcome:       scanOutcome(results),
		Scope:         ScopeDeploymentHost,
		ScannedAt:     time.Now().UTC(),
		ServerIP:      serverIP.String(),
		ServerCountry: serverCountry,
		ServerASN:     serverASN,
		Results:       results,
	}, nil
}

func prepareScannerOptions(opts *ScannerOptions) error {
	if opts.Concurrency == 0 {
		opts.Concurrency = 5
	}
	if opts.Timeout == 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Concurrency < 1 || opts.Concurrency > MaxConcurrency || opts.Timeout < 0 || opts.Timeout > MaxTimeoutSec*time.Second {
		return errors.New("scan settings exceed resource limits")
	}
	if opts.GeoDB == nil {
		var err error
		opts.GeoDB, err = geodb.DefaultGeoDB()
		if err != nil {
			return fmt.Errorf("load default geodb: %w", err)
		}
	}
	return nil
}

// scanAbortCause reports errors that stop the whole scan: provider refusal
// and an unavailable deployment-host observation path.
func scanAbortCause(err error) bool {
	return errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ErrDeploymentProbeUnavailable)
}

func probeCandidates(ctx context.Context, serverIP netip.Addr, opts ScannerOptions) ([]ScanResult, error) {
	domains := opts.Inventory.domains
	jobs := make(chan string, len(domains))
	results := make(chan ScanResult, len(domains))
	for _, domain := range domains {
		jobs <- domain
	}
	close(jobs)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for range min(opts.Concurrency, len(domains)) {
		wg.Go(func() {
			for domain := range jobs {
				res := scanCandidateDomain(ctx, domain, serverIP, opts)
				results <- res
				if scanAbortCause(res.cause) {
					cancel()
				}
			}
		})
	}
	wg.Wait()
	close(results)

	out := make([]ScanResult, 0, len(domains))
	for res := range results {
		if scanAbortCause(res.cause) {
			return nil, res.cause
		}
		out = append(out, res)
	}
	return out, nil
}

func scanOutcome(results []ScanResult) Outcome {
	var compatible, conclusive int
	for _, r := range results {
		switch {
		case r.Status == "ok":
			compatible++
			conclusive++
		case r.NegotiationMeasured && !r.CurveInconclusive, r.Status == "rejected_geo_mismatch", r.Status == "rejected_destination":
			conclusive++
		}
	}
	switch {
	case conclusive == 0:
		return OutcomeFailed
	case compatible == len(results):
		return OutcomeMeasured
	case compatible == 0 && conclusive == len(results):
		return OutcomeNoCompatibleTarget
	default:
		return OutcomePartial
	}
}

// scanResultRTTMS reads the observed duration for ranking; an absent duration
// sorts first, matching the zero value the ranking used before presence existed.
func scanResultRTTMS(r ScanResult) int64 {
	if r.RTTMS == nil {
		return 0
	}
	return *r.RTTMS
}

// RankScanResults sorts scan results in-place per production ranking rules:
// "ok" status candidates appear first, ordered by ProximityScore descending,
// then RTTMS ascending. Non-"ok" results follow, ordered alphabetically by domain.
func RankScanResults(results []ScanResult) {
	sort.Slice(results, func(i, j int) bool {
		iOk := results[i].Status == "ok"
		jOk := results[j].Status == "ok"
		if iOk && jOk {
			if results[i].ProximityScore != results[j].ProximityScore {
				return results[i].ProximityScore > results[j].ProximityScore
			}
			return scanResultRTTMS(results[i]) < scanResultRTTMS(results[j])
		}
		if iOk && !jOk {
			return true
		}
		if !iOk && jOk {
			return false
		}
		return results[i].Domain < results[j].Domain
	})
}
