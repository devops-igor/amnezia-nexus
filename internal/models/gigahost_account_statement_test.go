package models

// The attribution lifecycle, exercised at its own boundary.
//
// These two predicates decide whether an owner may be withdrawn and whether an attribution was
// withdrawn and not since replaced. Callers in other packages cover them through the
// association and reconciliation surfaces, but the vocabulary itself is a fact about the model:
// a value added to the lifecycle without a matching predicate answer is how a writer that
// records a withdrawal and a reader that honors it come to disagree.
//
// The combinations matter because the actor and the lifecycle are different facts. A statement
// whose authority a provider answer superseded keeps its actor - that is history - and must
// stop being withdrawable; a withdrawal keeps both its actor and its instant - also history -
// and must keep reading as withdrawn until something replaces it.

import "testing"

func TestProviderAccountStatedReadsTheLifecycleRatherThanTheActor(t *testing.T) {
	const account = "5202"
	cases := []struct {
		name  string
		order GigahostOrder
		want  bool
	}{
		{
			name:  "a statement with a current owner is withdrawable",
			order: GigahostOrder{ProviderAccountID: account, ProviderAccountStatement: GigahostAccountStatementStated},
			want:  true,
		},
		{
			name: "a statement whose authority a provider answer superseded is not",
			// The actor stays on the row as history; only the lifecycle moved.
			order: GigahostOrder{
				ProviderAccountID: account, ProviderAccountStatedBy: "alice",
				ProviderAccountStatedAt:  "2026-11-29T10:00:00Z",
				ProviderAccountStatement: GigahostAccountStatementNone,
			},
			want: false,
		},
		{
			name: "a withdrawn statement is not withdrawable again",
			order: GigahostOrder{
				ProviderAccountID: account, ProviderAccountStatedBy: "alice",
				ProviderAccountStatement: GigahostAccountStatementWithdrawn,
			},
			want: false,
		},
		{
			name: "a lifecycle without an owner has nothing to withdraw",
			order: GigahostOrder{
				ProviderAccountID: "", ProviderAccountStatedBy: "alice",
				ProviderAccountStatement: GigahostAccountStatementStated,
			},
			want: false,
		},
		{
			name:  "a purchase-recorded owner is not a statement",
			order: GigahostOrder{ProviderAccountID: account},
			want:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.order.ProviderAccountStated(); got != tc.want {
				t.Fatalf("ProviderAccountStated() = %t, want %t (%+v)", got, tc.want, tc.order)
			}
		})
	}
}

func TestProviderAccountWithdrawnReadsOnlyTheLifecycle(t *testing.T) {
	cases := []struct {
		name  string
		order GigahostOrder
		want  bool
	}{
		{
			name: "a withdrawal is the state an attribution resolves from",
			order: GigahostOrder{
				ProviderAccountID: "", ProviderAccountWithdrawnBy: "bob",
				ProviderAccountWithdrawnAt: "2026-11-29T11:00:00Z",
				ProviderAccountStatement:   GigahostAccountStatementWithdrawn,
			},
			want: true,
		},
		{
			// The withdrawal's own columns are history: they stay after a replacement
			// statement, and the replacement is what makes the owner current again.
			name: "a replacement statement ends the withdrawn state",
			order: GigahostOrder{
				ProviderAccountID: "5202", ProviderAccountWithdrawnBy: "bob",
				ProviderAccountStatement: GigahostAccountStatementStated,
			},
			want: false,
		},
		{
			name: "a provider-named owner is not withdrawn",
			order: GigahostOrder{
				ProviderAccountID:        "5101",
				ProviderAccountStatement: GigahostAccountStatementNone,
			},
			want: false,
		},
		{
			name:  "a never-stated order is not withdrawn",
			order: GigahostOrder{},
			want:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.order.ProviderAccountWithdrawn(); got != tc.want {
				t.Fatalf("ProviderAccountWithdrawn() = %t, want %t (%+v)", got, tc.want, tc.order)
			}
		})
	}
}
