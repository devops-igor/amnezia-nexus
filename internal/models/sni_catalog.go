package models

import "time"

// SNICatalogSnapshot records the upstream provenance of one imported CrUX
// country top list: the country list it belongs to, the upstream monthly
// snapshot name, the URL it was fetched from, when it was imported and how
// many origins it contained.
type SNICatalogSnapshot struct {
	Country    string    `json:"country"`
	Snapshot   string    `json:"snapshot"`
	SourceURL  string    `json:"source_url"`
	ImportedAt time.Time `json:"imported_at"`
	EntryCount int       `json:"entry_count"`
}

// SNICatalogEntry is one origin imported from a CrUX country top list.
//
// PopularityBucket is the CrUX popularity bucket (1000, 5000, 10000, 50000,
// 100000, 500000 or 1000000), not an exact rank. Country is the country list
// the origin was imported from; it is not the origin's hosting location.
// Catalog entries are searchable reference data only: they are never
// deployment targets, never auto-approved and imply no authorization to probe
// the origin.
type SNICatalogEntry struct {
	Country          string    `json:"country"`
	Origin           string    `json:"origin"`
	Hostname         string    `json:"hostname"`
	PopularityBucket int       `json:"popularity_bucket"`
	Snapshot         string    `json:"snapshot"`
	SourceURL        string    `json:"source_url"`
	ImportedAt       time.Time `json:"imported_at"`
}

// SNICatalogOriginForHostname renders the canonical origin for a validated
// CrUX hostname. The importer accepts only https origins without credentials,
// ports, paths, queries or fragments, so every stored origin is exactly this
// form and the lowercase hostname is the stored key.
func SNICatalogOriginForHostname(hostname string) string {
	return "https://" + hostname
}
