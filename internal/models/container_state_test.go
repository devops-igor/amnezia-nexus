package models

// The state vocabulary the protocol managers report for their containers.
//
// The server page chooses its controls from these values (Start for a stopped
// installation, Install only for an absent one), so the derivation is pinned
// here rather than only through a manager fixture: a wrong mapping makes an
// ordinary stop look like a fresh provisioning target.

import "testing"

func TestContainerStateForMatrices(t *testing.T) {
	cases := []struct {
		name    string
		exists  bool
		running bool
		want    string
	}{
		{"RunningContainer", true, true, ContainerStateRunning},
		{"StoppedContainerExists", true, false, ContainerStateStopped},
		{"AbsentContainer", false, false, ContainerStateAbsent},
		// A running observation implies existence even if the inventory read was
		// not consulted; reporting "absent" here would delete a live protocol.
		{"RunningImpliesExists", false, true, ContainerStateRunning},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ContainerStateFor(tc.exists, tc.running); got != tc.want {
				t.Errorf("ContainerStateFor(exists=%v, running=%v) = %q, want %q", tc.exists, tc.running, got, tc.want)
			}
		})
	}
}

// TestContainerStateVocabularyIsDistinct keeps the three states apart: two
// spellings for one state, or a state reusing another's word, would collapse
// the distinction the page depends on.
func TestContainerStateVocabularyIsDistinct(t *testing.T) {
	states := []string{ContainerStateRunning, ContainerStateStopped, ContainerStateAbsent}
	seen := make(map[string]bool, len(states))
	for _, state := range states {
		if state == "" {
			t.Errorf("a container state is empty")
		}
		if seen[state] {
			t.Errorf("container state %q is declared twice", state)
		}
		seen[state] = true
	}
}
