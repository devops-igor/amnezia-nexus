package snicatalog

import (
	"strings"
	"testing"
)

func TestNormalizeHostname(t *testing.T) {
	valid := map[string]string{
		"mail.ru":               "mail.ru",
		"WWW.Google.COM":        "www.google.com",
		"mail.ru.":              "mail.ru",
		"  Example.COM.  ":      "example.com",
		"a-b.example.co.uk":     "a-b.example.co.uk",
		"123.example.test":      "123.example.test",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
	}
	for raw, want := range valid {
		got, err := NormalizeHostname(raw)
		if err != nil {
			t.Errorf("NormalizeHostname(%q) error = %v, want %q", raw, err, want)
			continue
		}
		if got != want {
			t.Errorf("NormalizeHostname(%q) = %q, want %q", raw, got, want)
		}
	}

	tooLong := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 63)
	invalid := []string{
		"",
		"   ",
		".",
		"https://mail.ru",
		"http://mail.ru",
		"mail.ru/path",
		"mail.ru?x=1",
		"user@mail.ru",
		"user:pass@mail.ru",
		"mail.ru:443",
		"1.2.3.4",
		"2001:db8::1",
		"[2001:db8::1]",
		"mail_ru.com",
		"mail..ru",
		"-mail.ru",
		"mail-.ru",
		"mail.ru..",
		"localhost",
		"mail ru.com",
		strings.Repeat("a", 64) + ".com",
		tooLong,
	}
	for _, raw := range invalid {
		if got, err := NormalizeHostname(raw); err == nil {
			t.Errorf("NormalizeHostname(%q) = %q, want error", raw, got)
		}
	}
}
