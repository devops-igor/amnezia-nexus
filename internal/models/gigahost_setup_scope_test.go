package models

// The completion predicate and the attempt scope, at their own package boundary.
//
// The predicate is the one definition both the orders response and the store's backend
// mutation gate consult; it is measured here so a change to any of its three facts fails
// in the package that owns it rather than only somewhere downstream.

import (
	"context"
	"testing"
)

func TestGigahostOnboardingCompleted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		step   string
		intent *GigahostSetupIntent
		want   bool
	}{
		{name: "no record at all", want: false},
		{name: "a deployment still in progress", step: "enabling_backend", want: false},
		{name: "the ledger's ready step", step: GigahostDeployStepReady, want: true},
		{name: "the ready step survives padding and case", step: " Ready ", want: true},
		{name: "a job that has not finished", intent: &GigahostSetupIntent{State: SetupStateInstalling}, want: false},
		{name: "the job's ready state", intent: &GigahostSetupIntent{State: SetupStateReady}, want: true},
		{name: "the job's admission phase", intent: &GigahostSetupIntent{InstallPhaseDone: SetupPhaseEnabled}, want: true},
		{name: "an earlier proven phase", intent: &GigahostSetupIntent{InstallPhaseDone: SetupPhaseInstalled}, want: false},
		{name: "an admission phase stays on record after a later attempt's state", intent: &GigahostSetupIntent{
			State: SetupStateInstalling, InstallPhaseDone: SetupPhaseEnabled,
		}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := GigahostOnboardingCompleted(tc.step, tc.intent); got != tc.want {
				t.Fatalf("GigahostOnboardingCompleted(%q, %+v) = %v, want %v", tc.step, tc.intent, got, tc.want)
			}
		})
	}
}

func TestSetupAttemptScopeContext(t *testing.T) {
	var absent context.Context
	if _, ok := SetupAttemptScopeFrom(absent); ok {
		t.Fatal("a nil context carries no attempt identity")
	}
	if _, ok := SetupAttemptScopeFrom(context.Background()); ok {
		t.Fatal("an ordinary context carries no attempt identity")
	}
	want := SetupAttemptScope{OrderID: "ord_scope", Generation: 7, HasJob: true, Saved: true}
	got, ok := SetupAttemptScopeFrom(WithSetupAttemptScope(context.Background(), want))
	if !ok || got != want {
		t.Fatalf("round trip = %+v ok=%v, want %+v", got, ok, want)
	}
}
