package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestLoadDNSPilotEnrollment(t *testing.T) {
	pin := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	values := map[string]string{
		"SERVER_ID": "7", "HOST": "dns.example.test", "PORT": "22", "USER": "dns-fixture",
		"CLIENT_KEY_FINGERPRINT": pin, "HOST_KEY_PIN": pin, "INCARNATION": strings.Repeat("a", 32),
	}
	for key := range values {
		t.Setenv("DNS_PILOT_"+key, "")
	}
	t.Setenv("DATA_DIR", t.TempDir())
	cfg, err := Load()
	if err != nil || cfg.DNSPilot != (DNSPilotEnrollment{}) {
		t.Fatalf("default enrollment not empty: %v", err)
	}
	for key, value := range values {
		t.Setenv("DNS_PILOT_"+key, value)
	}
	want := DNSPilotEnrollment{7, "dns.example.test", 22, "dns-fixture", pin, pin, strings.Repeat("a", 32)}
	cfg, err = Load()
	if err != nil || cfg.DNSPilot != want {
		t.Fatalf("complete startup enrollment not loaded: %v", err)
	}
	for _, test := range []struct{ key, value string }{
		{"SERVER_ID", "01"}, {"SERVER_ID", "0"}, {"HOST", ""}, {"HOST", "::01"},
		{"HOST", "DNS.example.test"}, {"HOST", "host\nname"}, {"PORT", "65536"}, {"PORT", "0"},
		{"USER", "root"}, {"USER", "0"}, {"USER", ""}, {"HOST_KEY_PIN", pin + "="},
		{"CLIENT_KEY_FINGERPRINT", ""}, {"INCARNATION", strings.Repeat("A", 32)},
	} {
		t.Run(test.key+"/"+test.value, func(t *testing.T) {
			t.Setenv("DNS_PILOT_"+test.key, test.value)
			if cfg, err := Load(); err == nil || cfg != nil {
				t.Fatal("invalid startup reservation did not fail closed")
			}
		})
	}
	for _, host := range []string{"2001:db8::1", "192.0.2.1"} {
		t.Run(host, func(t *testing.T) {
			t.Setenv("DNS_PILOT_HOST", host)
			if _, err := Load(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
