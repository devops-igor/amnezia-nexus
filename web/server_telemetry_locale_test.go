package web

// Locale coverage for the two labels the server page gained when a protocol's
// container-state measurement fails.
//
// The repository's parity test compares the locales to each other, so a key
// copied into every bundle with an empty or wrong value passes it forever.
// These assertions are made against the interface instead: both keys carry text
// in all five bundles, and neither reuses the wording of the state next to it -
// an unmeasured protocol labelled "Running" or "Not installed" tells the
// operator the opposite of what the panel knows.

import (
	"strings"
	"testing"
)

// serverStatusUnknownKeys are the strings the unknown presentation renders.
var serverStatusUnknownKeys = []string{
	"container_status_unknown",
	"check_partial_unknown",
}

// TestServerStatusUnknownStringsExistInEveryLocale asserts presence and content.
func TestServerStatusUnknownStringsExistInEveryLocale(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)

	for _, key := range serverStatusUnknownKeys {
		for _, locale := range requiredLocales {
			value, ok := dictionaries[locale][key]
			if !ok {
				t.Errorf("%s.json is missing %q", locale, key)
				continue
			}
			if strings.TrimSpace(value) == "" {
				t.Errorf("%s.json has an empty value for %q", locale, key)
			}
		}
	}
}

// TestServerStatusUnknownStringsDifferFromAdjacentStates asserts the new labels
// are not another state's word in any bundle: "unknown" rendered with the
// running (or absent) label is the defect these strings exist to prevent, and
// it survives every key-count check.
func TestServerStatusUnknownStringsDifferFromAdjacentStates(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)

	adjacent := map[string][]string{
		"container_status_unknown": {"run", "stop", "not_installed"},
		"check_partial_unknown":    {"check_done", "check_error"},
	}
	for key, neighbours := range adjacent {
		for _, locale := range requiredLocales {
			value := dictionaries[locale][key]
			for _, neighbour := range neighbours {
				if other := dictionaries[locale][neighbour]; other != "" && value == other {
					t.Errorf("%s.json renders %q as %q, the same word as %q", locale, key, value, neighbour)
				}
			}
		}
	}
}
