//go:build with_utls

package handlers

// The two environment properties the Naive consumer fixture must hold at once:
//
//  1. the test that needs NAIVE_BIN_PATH keeps it for as long as it runs; and
//  2. no test leaks it past its own end.
//
// Those pull in opposite directions, which is why the write has exactly one owner:
// naiveConsumerPointPackageAt. t.Setenv gives both by construction - it applies to the
// calling test and Go restores the previous value when that test finishes - so the
// fixture is correct only while that remains the only writer. An earlier version also
// set and restored the variable by hand around the download, which made the value
// correct only inside the sync.Once.
//
// These cases deliberately do NOT require a downloadable binary. They are about who
// writes the variable and how long the write lives, so they must run everywhere: a
// guard of this shape skips on exactly the hosts where it is cheapest to break, and a
// skipped guard prints the same green line as a passing one.

import (
	"os"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel/naive"
)

// TestNaiveConsumerBinaryIsScopedToItsTest asserts both properties on the one function
// that owns the write.
func TestNaiveConsumerBinaryIsScopedToItsTest(t *testing.T) {
	const resolved = "/fixture/resolved/naive"

	ambient, hadAmbient := os.LookupEnv(naive.NaiveBinPathEnv)

	t.Run("visible-for-the-whole-nested-test", func(t *testing.T) {
		naiveConsumerPointPackageAt(t, resolved)

		// Read it back the way a later step in a caller would, after the write
		// returned: this is the access pattern the earlier restore-on-return broke,
		// because it left the variable at its pre-resolve value.
		got, present := os.LookupEnv(naive.NaiveBinPathEnv)
		if !present {
			t.Fatalf("%s is unset after the fixture pointed the package at %q, so every "+
				"later step of this test would resolve the wrong binary",
				naive.NaiveBinPathEnv, resolved)
		}
		if got != resolved {
			t.Fatalf("%s = %q, want the resolved %q", naive.NaiveBinPathEnv, got, resolved)
		}
	})

	// The nested test above has ended, which is a separate test to Go. A leak shows up
	// here as the parent observing the resolved path.
	got, present := os.LookupEnv(naive.NaiveBinPathEnv)
	if present != hadAmbient {
		t.Fatalf("%s presence after the nested test = %v, want the ambient %v (value %q): "+
			"the fixture leaked process-wide state past the test that set it",
			naive.NaiveBinPathEnv, present, hadAmbient, got)
	}
	if hadAmbient && got != ambient {
		t.Fatalf("%s = %q after the nested test, want the ambient %q: the fixture leaked "+
			"process-wide state past the test that set it", naive.NaiveBinPathEnv, got, ambient)
	}
}

// TestNaiveConsumerBinaryScopingPreservesAnAmbientValue is the control for the case
// above, and the direction a bare "is it unset" check cannot distinguish.
//
// When the surrounding environment already supplies a binary - which is how an operator
// or a CI step hands this package one - the fixture must restore THAT value, not unset
// it. Unsetting would be a leak of a different kind: the next test would silently stop
// seeing the operator's binary and go looking for one of its own.
func TestNaiveConsumerBinaryScopingPreservesAnAmbientValue(t *testing.T) {
	const ambientValue = "/fixture/operator-supplied/naive"

	t.Setenv(naive.NaiveBinPathEnv, ambientValue)

	t.Run("overrides-for-the-nested-test", func(t *testing.T) {
		naiveConsumerPointPackageAt(t, "/fixture/resolved/naive")
		got, present := os.LookupEnv(naive.NaiveBinPathEnv)
		if !present || got != "/fixture/resolved/naive" {
			t.Fatalf("%s = (%q, %v), want the nested test's resolved path",
				naive.NaiveBinPathEnv, got, present)
		}
	})

	got, present := os.LookupEnv(naive.NaiveBinPathEnv)
	if !present || got != ambientValue {
		t.Fatalf("%s = (%q, %v) after the nested test, want the ambient (%q, true)",
			naive.NaiveBinPathEnv, got, present, ambientValue)
	}
}
