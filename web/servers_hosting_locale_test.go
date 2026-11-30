package web

// Locale coverage for the hosting surface after the block moved off Settings.
//
// The repository asserts key parity across the five bundles, and parity compares the
// locales to each other: a string that names a block the interface no longer has, copied
// into every bundle, passes parity forever. These assertions are made against the
// interface instead: the keys it renders exist and carry text in all five, and the keys
// that named the removed block are absent from all five.

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
)

// hostingSurfaceLocaleKeys are the strings the relocated hosting card and the deployment
// cards render.
var hostingSurfaceLocaleKeys = []string{
	"servers_hosting_title",
	"gigahost_deployment_no_panel_server",
	"gigahost_deployment_not_set_up_admin_handoff",
	"gigahost_deployment_no_address",
	"gigahost_deployment_recorded_state",
	// The limit a deployment card states when nobody knows which account owns the
	// order: it is still live and still managed, but no inventory read may judge it.
	"gigahost_deployment_ownership_unknown",
	"deploy_vps_title",
	"deploy_vps_recent_orders",
	"setup_intents_title",
	"gigahost_association_title",
	// The ledger half of the association: the consent that settles a legacy order, the
	// count the preview reports, and the outcome. They are new in this round, which is
	// exactly the case a cross-locale parity check cannot see - a key copied into every
	// bundle with an empty value passes parity forever.
	"gigahost_association_include_unstated",
	"gigahost_association_preview_unstated",
	"gigahost_association_done_stated",
	// The disclosure and per-row selection: the account that answered, the heading over
	// the offered orders, and the label each checkbox carries. A count alone let an
	// administrator associate an order belonging to another account.
	"gigahost_association_preview_account",
	"gigahost_association_orders_title",
	"gigahost_association_order_choice",
	// The reversal surface: the statements on file, their consequence, and the control.
	"gigahost_association_stated_title",
	"gigahost_association_stated_none",
	"gigahost_association_stated_row",
	"gigahost_association_stated_retired",
	"gigahost_association_stated_live",
	"gigahost_association_withdraw",
	"gigahost_association_withdrawn",
	// The deployment state vocabulary the cards label their state with.
	"gigahost_status_stage_requested",
	"gigahost_status_stage_deploying",
	"gigahost_status_stage_ready",
	"gigahost_status_stage_failed",
	"gigahost_status_stage_deleted",
	"gigahost_status_stage_unknown",
}

// statementSurfaceLocaleKeys are the strings this round added for the association's ledger
// half and its reversal. They are listed separately from the surface above because each one
// carries a placeholder the panel substitutes, and a translation that dropped or reordered
// one would render a sentence that cannot be read.
var statementSurfaceLocaleKeys = map[string][]string{
	"gigahost_association_include_unstated": {},
	"gigahost_association_preview_account":  {"%s"},
	"gigahost_association_orders_title":     {},
	"gigahost_association_order_choice":     {"%s"},
	"gigahost_association_preview_unstated": {"%d"},
	"gigahost_association_done_stated":      {"%d"},
	"gigahost_association_stated_row":       {"%s", "%s", "%s", "%s"},
	"gigahost_association_withdrawn":        {"%s", "%s"},
}

// removedHostingBlockKeys are the strings that named the Settings hosting block. A key
// left behind is a key the interface can still say the block exists.
var removedHostingBlockKeys = []string{
	"gigahost_settings_title",
	"gigahost_deployments_desc",
	"gigahost_deployment_state_not_set_up",
	"gigahost_deployment_not_set_up",
}

// removedHostingBlockTitles are the names the removed block carried in each locale. No
// value in any bundle may still name it: a translated leftover is invisible to a
// key-parity check and visible to the reader as a surface that no longer exists.
var removedHostingBlockTitles = []string{
	"Gigahost Cloud Hosting",
	"Hébergement Gigahost Cloud",
	"Хостинг Gigahost Cloud",
	"Gigahost 云主机",
	"میزبانی ابری گیگاهوست",
}

// hostingLocaleDictionaries reads all five bundles.
func hostingLocaleDictionaries(t *testing.T) map[string]map[string]string {
	t.Helper()
	transFS, err := GetTranslationsSubFS()
	if err != nil {
		t.Fatalf("GetTranslationsSubFS failed: %v", err)
	}
	dictionaries := make(map[string]map[string]string, len(requiredLocales))
	for _, locale := range requiredLocales {
		data, err := fs.ReadFile(transFS, locale+".json")
		if err != nil {
			t.Fatalf("read %s.json: %v", locale, err)
		}
		var dict map[string]string
		if err := json.Unmarshal(data, &dict); err != nil {
			t.Fatalf("%s.json is not valid JSON: %v", locale, err)
		}
		dictionaries[locale] = dict
	}
	return dictionaries
}

// TestHostingSurfaceStringsExistInEveryLocale asserts presence and content, not parity: a
// key copied into every bundle with an empty value labels nothing.
func TestHostingSurfaceStringsExistInEveryLocale(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)

	for _, key := range hostingSurfaceLocaleKeys {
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

// TestStatementStringsCarryTheirPlaceholdersInEveryLocale asserts the substitution contract
// of the strings this round added, in each bundle: the template is filled in order, so a
// locale that dropped a placeholder renders a sentence with a fact missing, and one that
// reordered them renders a sentence that is wrong rather than empty. parity cannot see either
// - it compares the key sets to each other.
func TestStatementStringsCarryTheirPlaceholdersInEveryLocale(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)

	for key, placeholders := range statementSurfaceLocaleKeys {
		for _, locale := range requiredLocales {
			value, ok := dictionaries[locale][key]
			if !ok {
				t.Errorf("%s.json is missing %q", locale, key)
				continue
			}
			next := 0
			for i := 0; i < len(value); i++ {
				if value[i] != '%' || i+1 >= len(value) {
					continue
				}
				verb := string(value[i+1])
				if verb != "d" && verb != "s" && verb != "%" {
					continue
				}
				if verb == "%" {
					i++
					continue
				}
				if next >= len(placeholders) {
					t.Errorf("%s.json %q has more placeholders than the %d the caller supplies: %q",
						locale, key, len(placeholders), value)
					break
				}
				if want := placeholders[next]; "%"+verb != want {
					t.Errorf("%s.json %q placeholder %d is %q, want %q: %q",
						locale, key, next+1, "%"+verb, want, value)
				}
				next++
			}
			if next != len(placeholders) {
				t.Errorf("%s.json %q carries %d of the %d placeholders the caller supplies: %q",
					locale, key, next, len(placeholders), value)
			}
		}
	}
}

// TestWithdrawalWordingIsItsOwnDecision pins the one pair of strings a reader could see
// merged: taking back a statement about where an order lives is not the same act as deleting
// it, and the two must not be worded as each other in any locale. A deletion rendered with
// the withdrawal word tells the operator the deployment is gone when it is not.
func TestWithdrawalWordingIsItsOwnDecision(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)

	pairs := [][2]string{
		{"gigahost_association_withdraw", "gigahost_association_confirm"},
		{"gigahost_association_stated_retired", "gigahost_association_stated_live"},
	}
	for _, pair := range pairs {
		for _, locale := range requiredLocales {
			left, leftOK := dictionaries[locale][pair[0]]
			right, rightOK := dictionaries[locale][pair[1]]
			if !leftOK || !rightOK {
				t.Errorf("%s.json is missing %q or %q", locale, pair[0], pair[1])
				continue
			}
			if strings.EqualFold(strings.TrimSpace(left), strings.TrimSpace(right)) {
				t.Errorf("%s.json words %q and %q identically (%q); they are different acts",
					locale, pair[0], pair[1], left)
			}
		}
	}
}

// TestRemovedHostingBlockStringsAreGone asserts the removal in every bundle, by key and by
// the name the block carried.
func TestRemovedHostingBlockStringsAreGone(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)
	for _, locale := range requiredLocales {
		for _, key := range removedHostingBlockKeys {
			if value, ok := dictionaries[locale][key]; ok {
				t.Errorf("%s.json still carries %q = %q, which names the removed hosting block", locale, key, value)
			}
		}
		for key, value := range dictionaries[locale] {
			for _, title := range removedHostingBlockTitles {
				if strings.Contains(value, title) {
					t.Errorf("%s.json names the removed hosting block in %q: %q", locale, key, value)
				}
			}
		}
	}
}

// TestNoStringPointsAtSettingsForSetup pins the sentence that sent the reader to the block
// that is gone. A pointer at a removed surface is worse than no pointer: the reader
// follows it and finds nothing.
func TestNoStringPointsAtSettingsForSetup(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)

	for _, locale := range requiredLocales {
		for key, value := range dictionaries[locale] {
			lowered := strings.ToLower(value)
			if strings.Contains(lowered, "settings > gigahost") || strings.Contains(lowered, "/settings#gigahost") {
				t.Errorf("%s.json points at the removed hosting block in %q: %q", locale, key, value)
			}
		}
	}
}
