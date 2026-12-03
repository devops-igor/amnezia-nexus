package awg

import (
	"reflect"
	"testing"
)

// The saved/running comparison folds only the explicit "off" that the pinned
// userspace readback prints for an omitted compatibility-mode flag. It must not
// treat any other value, or any other directive, as equivalent.
func TestNormalizeAWGRuntimeDisabledFlags(t *testing.T) {
	base := func() map[string]map[string]string {
		return map[string]map[string]string{
			"[interface]": {
				"privatekey": "PUB",
				"s1":         "12",
			},
			"[peer]": {"publickey": "PEER", "allowedips": "192.0.2.2/32"},
		}
	}
	cases := []struct {
		name     string
		saved    func(map[string]map[string]string)
		runtime  func(map[string]map[string]string)
		wantSame bool
	}{
		{
			name: "omitted_matches_explicit_off",
			runtime: func(s map[string]map[string]string) {
				s["[interface]"]["randomtrailers"] = "off"
				s["[interface]"]["disablecookies"] = "off"
			},
			wantSame: true,
		},
		{
			name:     "explicit_off_matches_omitted",
			saved:    func(s map[string]map[string]string) { s["[interface]"]["randomtrailers"] = "off" },
			wantSame: true,
		},
		{
			name: "explicit_on_matches_explicit_on",
			saved: func(s map[string]map[string]string) {
				s["[interface]"]["randomtrailers"] = "on"
				s["[interface]"]["disablecookies"] = "on"
			},
			runtime: func(s map[string]map[string]string) {
				s["[interface]"]["randomtrailers"] = "on"
				s["[interface]"]["disablecookies"] = "on"
			},
			wantSame: true,
		},
		{
			name:    "saved_on_runtime_off_differs",
			saved:   func(s map[string]map[string]string) { s["[interface]"]["randomtrailers"] = "on" },
			runtime: func(s map[string]map[string]string) { s["[interface]"]["randomtrailers"] = "off" },
		},
		{
			name:    "saved_omitted_runtime_on_differs",
			runtime: func(s map[string]map[string]string) { s["[interface]"]["randomtrailers"] = "on" },
		},
		{
			name:    "other_directive_still_compared",
			saved:   func(s map[string]map[string]string) { s["[interface]"]["s1"] = "12" },
			runtime: func(s map[string]map[string]string) { s["[interface]"]["s1"] = "13" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved, runtime := base(), base()
			if tc.saved != nil {
				tc.saved(saved)
			}
			if tc.runtime != nil {
				tc.runtime(runtime)
			}
			normalizeAWGRuntimeDisabledFlags(saved)
			normalizeAWGRuntimeDisabledFlags(runtime)
			same := reflect.DeepEqual(saved, runtime)
			if same != tc.wantSame {
				t.Fatalf("equivalent=%t, want %t (saved=%v runtime=%v)", same, tc.wantSame, saved, runtime)
			}
		})
	}
}
