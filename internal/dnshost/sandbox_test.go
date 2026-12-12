package dnshost

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The filter is installed once per thread group and cannot be removed, so the
// probe runs in a child process.
func TestBlockInetSockets(t *testing.T) {
	if os.Getenv("DNSHOST_SECCOMP_CHILD") == "1" {
		seccompProbe()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestBlockInetSockets")
	cmd.Env = append(os.Environ(), "DNSHOST_SECCOMP_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("probe failed: %v: %s", err, out)
	}
}

func seccompProbe() {
	if err := BlockInetSockets(); err != nil {
		os.Exit(3)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != unix.EPERM {
		os.Exit(4)
	}
	if fd >= 0 {
		os.Exit(5)
	}
	fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err != unix.EPERM || fd >= 0 {
		os.Exit(6)
	}
	fd, err = unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil || fd < 0 {
		os.Exit(7)
	}
	_ = unix.Close(fd)
}

func TestCheckGrant(t *testing.T) {
	cfg := Config{GrantUser: "pilot", GrantUID: 1000}
	env := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	granted := map[string]string{"SUDO_USER": "pilot", "SUDO_UID": "1000"}
	if err := CheckGrant(cfg, 0, env(granted)); err != nil {
		t.Fatalf("enrolled invocation refused: %v", err)
	}
	cases := map[string]struct {
		euid   int
		values map[string]string
	}{
		"not root":         {1000, granted},
		"wrong account":    {0, map[string]string{"SUDO_USER": "other", "SUDO_UID": "1000"}},
		"wrong uid":        {0, map[string]string{"SUDO_USER": "pilot", "SUDO_UID": "1001"}},
		"missing identity": {0, map[string]string{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if err := CheckGrant(cfg, tc.euid, env(tc.values)); err == nil {
				t.Fatalf("invocation accepted: %+v", tc)
			}
		})
	}
}

func TestAdmissionFailureHasNoReply(t *testing.T) {
	h, launch, _ := newHost(t)
	staging := filepath.Join(h.cfg.StateDir, "ops", ".staging-"+testOperation)
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	got := serve(t, h, submitFrame(testRequest, testOperation, testToken, testCandidate))
	if got.code != 3 || got.reply != nil || got.err == "" {
		t.Fatalf("failed admission = %+v", got)
	}
	if len(launch.calls) != 0 {
		t.Fatalf("failed admission started work")
	}
}

func TestLoadConfigRefusesMalformedEnrollment(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"missing key":     "incarnation=" + testIncarnation + "\ntoken=" + testToken + "\ngrant_user=pilot\n",
		"root account":    "incarnation=" + testIncarnation + "\ntoken=" + testToken + "\ngrant_user=root\ngrant_uid=0\n",
		"short token":     "incarnation=abc\ntoken=" + testToken + "\ngrant_user=pilot\ngrant_uid=1000\n",
		"duplicate key":   "incarnation=" + testIncarnation + "\ntoken=" + testToken + "\ntoken=" + testToken + "\ngrant_user=pilot\ngrant_uid=1000\n",
		"non-numeric uid": "incarnation=" + testIncarnation + "\ntoken=" + testToken + "\ngrant_user=pilot\ngrant_uid=abc\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := dir + "/" + strings.ReplaceAll(name, " ", "-")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(path); err == nil {
				t.Fatalf("enrollment accepted: %q", body)
			}
		})
	}
	good := dir + "/good"
	if err := os.WriteFile(good, []byte("incarnation="+testIncarnation+"\ntoken="+testToken+"\ngrant_user=pilot\ngrant_uid=1000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(good)
	if err != nil || cfg.GrantUID != 1000 || cfg.GrantUser != "pilot" || cfg.StateDir != StateDir {
		t.Fatalf("config = %+v err=%v", cfg, err)
	}
}
