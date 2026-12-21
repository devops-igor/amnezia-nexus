package snicatalog

import (
	"strings"
)

// NormalizeHostname validates one operator-supplied catalog hostname and
// returns its canonical lowercase DNS spelling. A single trailing root dot is
// tolerated and removed; a URL, IP literal, port, credentials, path, empty
// value or any name over 253 characters is refused. The catalog importer
// applies the same rules to stored hostnames, so an accepted authorization key
// always names an exact catalog entry.
func NormalizeHostname(raw string) (string, error) {
	hostname := strings.ToLower(strings.TrimSpace(raw))
	hostname = strings.TrimSuffix(hostname, ".")
	if err := validateHostname(hostname); err != nil {
		return "", err
	}
	return hostname, nil
}
