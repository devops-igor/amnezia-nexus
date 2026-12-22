package config

import (
	"os"
	"testing"
)

// TestSNICatalogRefreshSwitchEnvOverride covers SNI_CATALOG_REFRESH_ENABLED
// parsing: download is on by default (owner decision), an explicit falsy
// value disables it, an invalid value keeps it off, and truthy values enable it.
func TestSNICatalogRefreshSwitchEnvOverride(t *testing.T) {
	tmpDir := t.TempDir()

	cases := []struct {
		raw  string
		want bool
	}{
		{"", true},
		{"1", true},
		{"true", true},
		{"TRUE", true},
		{"True", true},
		{"0", false},
		{"false", false},
		{"False", false},
		{"FALSE", false},
		{"no", false},
		{"garbage", false},
		{" 1 ", true},
		{" false ", false},
	}

	for _, tc := range cases {
		t.Run("value="+tc.raw, func(t *testing.T) {
			os.Unsetenv("SECRET_KEY")
			os.Unsetenv("SNI_CATALOG_REFRESH_ENABLED")
			os.Setenv("DATA_DIR", tmpDir)
			defer os.Unsetenv("DATA_DIR")

			if tc.raw != "" {
				os.Setenv("SNI_CATALOG_REFRESH_ENABLED", tc.raw)
				defer os.Unsetenv("SNI_CATALOG_REFRESH_ENABLED")
			}

			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig failed: %v", err)
			}
			if cfg.SNICatalogRefreshEnabled != tc.want {
				t.Errorf("SNI_CATALOG_REFRESH_ENABLED=%q: got SNICatalogRefreshEnabled=%v, want %v", tc.raw, cfg.SNICatalogRefreshEnabled, tc.want)
			}
		})
	}

	os.Unsetenv("SNI_CATALOG_REFRESH_ENABLED")
}
