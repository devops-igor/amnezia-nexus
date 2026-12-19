package models

import "time"

// SNIEvidenceTTL is the single bounded freshness lifetime of persisted scan
// evidence. The scanner cache read, the install evidence check and the
// client-side evidence selection all use this one value.
const SNIEvidenceTTL = 10 * time.Minute

// SNIEvidenceScope identifies the exact server, engine profile and
// deployment-host network context a cached scan evidence record belongs to.
// A scope is never shared across servers, profiles, deployment hosts or
// resolver/scan configurations: changing any component selects a different
// scope and the old rows are no longer readable.
type SNIEvidenceScope struct {
	ServerID       int64
	EngineProfile  string
	DeploymentHost string
	NetworkContext string
}

// SNIEvidenceRecord is one positively validated, bounded-retention scan
// evidence entry for a domain in one scope. Only compatible, fully observed
// candidates with a positive sample are persisted; the store refuses
// negative, unknown, partial or stale evidence. Stale is computed on read and
// never persisted.
type SNIEvidenceRecord struct {
	Domain              string    `json:"domain"`
	Status              string    `json:"status"`
	Compatibility       string    `json:"compatibility"`
	ResolvedIPs         []string  `json:"resolved_ips"`
	TLS13               bool      `json:"tls13"`
	Curve               string    `json:"curve,omitempty"`
	X25519              bool      `json:"x25519"`
	ALPN                string    `json:"alpn,omitempty"`
	ALPNH2              bool      `json:"alpn_h2"`
	NegotiationMeasured bool      `json:"negotiation_measured"`
	CertChainBytes      *int      `json:"cert_chain_bytes,omitempty"`
	PQCapable           *bool     `json:"pq_capable,omitempty"`
	GroupUnobserved     bool      `json:"group_unobserved,omitempty"`
	ObservationCount    int       `json:"observation_count"`
	SuccessCount        int       `json:"success_count"`
	SuccessRate         float64   `json:"success_rate"`
	MedianMS            *int64    `json:"median_ms,omitempty"`
	MinMS               *int64    `json:"min_ms,omitempty"`
	MaxMS               *int64    `json:"max_ms,omitempty"`
	MeasuredAt          time.Time `json:"measured_at"`
	ObservedAt          time.Time `json:"observed_at"`
	ExpiresAt           time.Time `json:"expires_at"`
	Stale               bool      `json:"stale,omitempty"`
}
