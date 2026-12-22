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

// TestSNICatalogUpstreamBaseEnvOverride covers SNI_CATALOG_UPSTREAM_BASE_URL:
// empty keeps the pinned public upstream, one absolute http(s) base is accepted
// and normalized, and a value that cannot serve as a base URL is refused at
// startup instead of silently falling back to the public upstream.
func TestSNICatalogUpstreamBaseEnvOverride(t *testing.T) {
	tmpDir := t.TempDir()

	valid := []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"http://172.17.0.1:18080", "http://172.17.0.1:18080"},
		{"https://fixture.example/base/", "https://fixture.example/base"},
		{"  http://fixture.example  ", "http://fixture.example"},
	}
	for _, tc := range valid {
		t.Run("valid="+tc.raw, func(t *testing.T) {
			os.Unsetenv("SECRET_KEY")
			os.Setenv("DATA_DIR", tmpDir)
			defer os.Unsetenv("DATA_DIR")
			os.Unsetenv("SNI_CATALOG_UPSTREAM_BASE_URL")
			if tc.raw != "" {
				os.Setenv("SNI_CATALOG_UPSTREAM_BASE_URL", tc.raw)
				defer os.Unsetenv("SNI_CATALOG_UPSTREAM_BASE_URL")
			}
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig failed: %v", err)
			}
			if cfg.SNICatalogUpstreamBaseURL != tc.want {
				t.Errorf("SNI_CATALOG_UPSTREAM_BASE_URL=%q: got %q, want %q", tc.raw, cfg.SNICatalogUpstreamBaseURL, tc.want)
			}
		})
	}

	invalid := []string{
		"ftp://fixture.example",
		"/relative/path",
		"fixture.example",
		"http://user:pass@fixture.example",
		"http://fixture.example?ref=main",
		"http://fixture.example#frag",
		"http://",
	}
	for _, raw := range invalid {
		t.Run("invalid="+raw, func(t *testing.T) {
			os.Unsetenv("SECRET_KEY")
			os.Setenv("DATA_DIR", tmpDir)
			defer os.Unsetenv("DATA_DIR")
			os.Setenv("SNI_CATALOG_UPSTREAM_BASE_URL", raw)
			defer os.Unsetenv("SNI_CATALOG_UPSTREAM_BASE_URL")
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("SNI_CATALOG_UPSTREAM_BASE_URL=%q: LoadConfig accepted an unusable base URL", raw)
			}
		})
	}
}
