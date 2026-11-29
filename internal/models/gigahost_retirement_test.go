package models

// The retirement decision, exercised at its own boundary.
//
// Every consumer of an order's life asks this one predicate: the grid card, the history
// stage, the saved setup approvals and both background workers. Callers in other packages
// cover it through their own surfaces, but the vocabulary itself is a fact about the model,
// so it is pinned here too - a spelling nobody listed, or a provenance combination nobody
// expected, must answer the same way no matter which consumer is asking.
//
// The cases that matter are the ones that look identical in the ledger's status column: a
// provider that ended provisioning and an install this panel ran and failed both record
// `failed`. Only the onboarding journal separates them, and getting that wrong in either
// direction is a real defect - one hides a recoverable job, the other offers work that
// cannot succeed.

import "testing"

func TestGigahostOrderEndedStatusVocabulary(t *testing.T) {
	cases := []struct {
		status string
		want   bool
	}{
		// The provider spells a cancellation both ways in different fields, and its
		// deletion vocabulary has two words for one fact.
		{"cancelled", true},
		{"canceled", true},
		{"deleted", true},
		{"terminated", true},
		// Case and surrounding whitespace come from the ledger, not from a claim.
		{"  CANCELLED  ", true},
		{"Terminated", true},
		// `failed` is deliberately NOT an ending here: it is only final when nothing local
		// records an install attempt, which is a separate question (see the table below).
		{"failed", false},
		{"error", false},
		// Ordinary live and in-flight states.
		{"ready", false},
		{"active", false},
		{"deploying", false},
		{"pending", false},
		{"installing_protocol", false},
		{"", false},
		// An unrecognised spelling is not an ending: the panel reports what it does not
		// know as unknown rather than inventing a deletion.
		{"something_new", false},
	}
	for _, tc := range cases {
		t.Run(tc.status, func(t *testing.T) {
			if got := IsGigahostOrderEndedStatus(tc.status); got != tc.want {
				t.Errorf("IsGigahostOrderEndedStatus(%q) = %v, want %v", tc.status, got, tc.want)
			}
		})
	}
}

func TestGigahostOrderFailedStatusVocabulary(t *testing.T) {
	cases := map[string]bool{
		"failed":          true,
		"error":           true,
		" FAILED ":        true,
		"failed_provider": false,
		"ready":           false,
		"cancelled":       false,
		"":                false,
	}
	for status, want := range cases {
		if got := IsGigahostOrderFailedStatus(status); got != want {
			t.Errorf("IsGigahostOrderFailedStatus(%q) = %v, want %v", status, got, want)
		}
	}
}

// TestGigahostOrderRetired is the whole decision, over the combinations that occur.
//
// The two failure rows are the point of the table: same status, same absence record, and
// opposite answers, because the panel's own journal says whether an install was attempted.
func TestGigahostOrderRetired(t *testing.T) {
	const step = "installing_protocol"
	const absentAt = "2026-11-28T10:00:00Z"
	const panelServerID = int64(7301)

	cases := []struct {
		name  string
		order GigahostOrder
		want  bool
	}{
		{
			name:  "a live order is not retired",
			order: GigahostOrder{Status: "ready"},
			want:  false,
		},
		{
			name:  "a recorded absence retires it whatever the status says",
			order: GigahostOrder{Status: "ready", ProviderAbsentAt: absentAt},
			want:  true,
		},
		{
			name:  "a recorded ending retires it",
			order: GigahostOrder{Status: "cancelled"},
			want:  true,
		},
		{
			// The defect this round exists to correct: no journal, so nothing can be
			// retried onto a deployment the provider never provisioned.
			name:  "a provider-final failure retires it",
			order: GigahostOrder{Status: "failed"},
			want:  true,
		},
		{
			// The paired direction: this panel ran the install and it failed, so the
			// operator has real work they can retry.
			name:  "a journal-backed failure does not",
			order: GigahostOrder{Status: "failed", Step: step},
			want:  false,
		},
		{
			// The second form of journal evidence: the registration the journal mirrors
			// onto the ledger when an install completes.
			name:  "a mirrored panel server is journal evidence too",
			order: GigahostOrder{Status: "failed", NexusServerID: panelServerID},
			want:  false,
		},
		{
			// Absence and a journal can both be true; the ending still wins, because the
			// deployment is gone regardless of what the panel attempted against it.
			name:  "an absence outranks a journal-backed failure",
			order: GigahostOrder{Status: "failed", Step: step, ProviderAbsentAt: absentAt},
			want:  true,
		},
		{
			// A step alone does not make a live order retired.
			name:  "a completed install with a step is still live",
			order: GigahostOrder{Status: "ready", Step: "ready"},
			want:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.order.Retired(); got != tc.want {
				t.Errorf("Retired() = %v, want %v for %+v", got, tc.want, tc.order)
			}
			// The two halves the decision is built from must agree with it, so a consumer
			// that asks a narrower question cannot contradict the wide one.
			if tc.order.FailureIsProviderFinal() && !tc.order.Retired() {
				t.Errorf("FailureIsProviderFinal() = true but Retired() = false for %+v", tc.order)
			}
		})
	}
}

// TestGigahostOrderProviderAbsenceRequiresATimestamp pins the zero-value reading: an empty
// record is "not observed", never "observed as absent".
func TestGigahostOrderProviderAbsenceRequiresATimestamp(t *testing.T) {
	for _, value := range []string{"", "   "} {
		order := GigahostOrder{Status: "ready", ProviderAbsentAt: value}
		if order.ProviderAbsent() {
			t.Errorf("ProviderAbsent() = true for %q; an empty record is no observation", value)
		}
		if order.Retired() {
			t.Errorf("Retired() = true for %q; no observation must not retire an order", value)
		}
	}
}

// TestGigahostOrderDeletedVocabularyIsContainedInEnded pins the relationship two different
// decisions depend on.
//
// The provider-observation path repairs a recorded deletion from an affirmative inventory
// listing, and the store refuses every other replacement of a recorded ending. If a spelling
// existed in the deletion list but not in the ending list, that repair would become the one
// route through which a live answer could reach a row the panel considers finished. The two
// lists therefore have to nest, and this test says so rather than leaving it to a reader.
func TestGigahostOrderDeletedVocabularyIsContainedInEnded(t *testing.T) {
	if len(gigahostOrderDeletedSpellings) == 0 {
		t.Fatal("the deletion vocabulary is empty, so nothing distinguishes a server claim")
	}
	for _, spelling := range gigahostOrderDeletedSpellings {
		if !IsGigahostOrderEndedStatus(spelling) {
			t.Errorf("%q claims the deployed server is gone but is not a recorded ending", spelling)
		}
		if !IsGigahostOrderDeletedStatus(spelling) {
			t.Errorf("%q is listed as a deletion spelling but the predicate denies it", spelling)
		}
	}
	// The cancellation spellings are endings but never deletions: the provider spelling both
	// ways in different fields, and neither says the server is gone.
	for _, spelling := range []string{"cancelled", "canceled"} {
		if !IsGigahostOrderEndedStatus(spelling) {
			t.Errorf("%q must remain a recorded ending", spelling)
		}
		if IsGigahostOrderDeletedStatus(spelling) {
			t.Errorf("%q must not be correctable by an inventory listing", spelling)
		}
	}
	// A failure is neither: it is an execution outcome whose finality depends on the journal.
	if IsGigahostOrderDeletedStatus("failed") {
		t.Error("a failure is not a claim about the deployed server")
	}
}

// TestProviderAccountKnownIsAboutTheRecordedOwner pins the ownership predicate every
// inventory read consults. It is deliberately distinct from ProviderAbsent and from
// purchase provenance: an order can be one this panel bought and still have an unknown
// owner, and that is exactly the state that must never justify a retirement.
func TestProviderAccountKnownIsAboutTheRecordedOwner(t *testing.T) {
	panelPurchased := PurchaseOriginPanelPurchase

	cases := []struct {
		name  string
		order GigahostOrder
		want  bool
	}{
		{"recorded owner", GigahostOrder{ProviderAccountID: "1111"}, true},
		{"owner with surrounding space", GigahostOrder{ProviderAccountID: "  1111  "}, true},
		{"no owner", GigahostOrder{}, false},
		{"whitespace only", GigahostOrder{ProviderAccountID: "   "}, false},
		{
			name:  "a panel purchase with no owner is still unknown",
			order: GigahostOrder{PurchaseOrigin: panelPurchased, Status: "ready"},
			want:  false,
		},
		{
			name:  "an absence record says nothing about ownership",
			order: GigahostOrder{ProviderAbsentAt: "2026-11-29T10:00:00Z"},
			want:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.order.ProviderAccountKnown(); got != tc.want {
				t.Fatalf("ProviderAccountKnown = %v, want %v for %+v", got, tc.want, tc.order)
			}
		})
	}
}
