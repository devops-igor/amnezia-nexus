package models

import "time"

// SNIServerAuthorization is one explicit operator authorization for a named
// CrUX catalog hostname to be probed from one server. Country and Snapshot
// record the retained catalog provenance the operator authorized from; the
// record stays valid when the retained snapshot later changes. ServerHost and
// HostFingerprint bind the grant to the managed host identity observed when
// the operator confirmed permission: a server replacement or reinstall that
// changes the host or the verified SSH host fingerprint makes the old grant
// inactive until an administrator explicitly re-authorizes it. Permission
// Confirmed records the operator's attestation only; the portal never verified
// or granted permission. Importing, searching or refreshing the catalog never
// creates one.
type SNIServerAuthorization struct {
	ServerID            int64     `json:"server_id"`
	Domain              string    `json:"domain"`
	Country             string    `json:"country"`
	Snapshot            string    `json:"snapshot"`
	ServerHost          string    `json:"server_host"`
	HostFingerprint     string    `json:"host_fingerprint"`
	PermissionConfirmed bool      `json:"permission_confirmed"`
	AuthorizedAt        time.Time `json:"authorized_at"`
}
