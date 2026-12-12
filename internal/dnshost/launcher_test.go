package dnshost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSystemdRun is a controlled double for systemd-run: it records the argv the
// launcher would start and reports the exit status the test asks for.
func fakeSystemdRun(t *testing.T, exit int) (string, string) {
	t.Helper()
	dir := t.TempDir()
	capture := filepath.Join(dir, "argv")
	script := filepath.Join(dir, "systemd-run")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + capture + "\nexit " + itoa(exit) + "\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return script, capture
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}

func TestSystemdLauncherArgs(t *testing.T) {
	script, capture := fakeSystemdRun(t, 0)
	launcher := SystemdLauncher{SystemdRun: script, Driver: "/usr/local/sbin/nexus-dns-v3"}
	if err := launcher.Start(testOperation, testExpected, "/var/lib/nexus-dns-v1/ops/x/candidate", "/var/lib/nexus-dns-v1/ops/x/env"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := []string{
		"--quiet", "--collect", "--unit=nexus-dns-v1-apply-" + testOperation,
		"--property=Type=oneshot",
		"--property=StandardInput=file:/var/lib/nexus-dns-v1/ops/x/candidate",
		"--property=EnvironmentFile=/var/lib/nexus-dns-v1/ops/x/env",
		"--property=TimeoutStartSec=240", "--property=UMask=0077",
		"--", "/usr/local/sbin/nexus-dns-v3", "apply", testOperation, testExpected,
	}
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Fatalf("argv = %q want %q", args, want)
	}
}

func TestSystemdLauncherRefusesUnvalidatedID(t *testing.T) {
	script, _ := fakeSystemdRun(t, 0)
	launcher := SystemdLauncher{SystemdRun: script, Driver: "/usr/local/sbin/nexus-dns-v3"}
	for _, op := range []string{"", "../evil", "A B", strings.Repeat("a", 31)} {
		if err := launcher.Start(op, testExpected, "c", "e"); err == nil {
			t.Fatalf("started with op id %q", op)
		}
	}
}

func TestSystemdLauncherReportsFailure(t *testing.T) {
	script, _ := fakeSystemdRun(t, 7)
	launcher := SystemdLauncher{SystemdRun: script, Driver: "/usr/local/sbin/nexus-dns-v3"}
	err := launcher.Start(testOperation, testExpected, "c", "e")
	if err == nil || !strings.Contains(err.Error(), "apply unit did not start") {
		t.Fatalf("error = %v", err)
	}
}
