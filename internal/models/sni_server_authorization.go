package models

import "time"

// SNIServerAuthorization is one explicit operator authorization for a named
// CrUX catalog hostname to be probed from one server. Country and Snapshot
// record the retained catalog provenance the operator authorized from; the
// record stays valid when the server's detected country or the retained
// snapshot later changes, until an administrator revokes it for that server.
// Importing, searching or refreshing the catalog never creates one.
type SNIServerAuthorization struct {
	ServerID     int64     `json:"server_id"`
	Domain       string    `json:"domain"`
	Country      string    `json:"country"`
	Snapshot     string    `json:"snapshot"`
	AuthorizedAt time.Time `json:"authorized_at"`
}
