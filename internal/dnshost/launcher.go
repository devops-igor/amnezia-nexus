package dnshost

import (
	"fmt"
	"os/exec"
	"strings"
)

// SystemdLauncher starts one bounded transient unit per admitted operation, so
// the apply run survives the SSH session and the boot unit still owns crash
// recovery. Arguments are the validated operation id and expected address only;
// the driver path and systemd-run path are fixed by the enrollment code.
type SystemdLauncher struct {
	SystemdRun string
	Driver     string
}

func (l SystemdLauncher) Start(op, expectedIPv4, candidatePath, envPath string) error {
	if !tokenPattern.MatchString(op) {
		return fmt.Errorf("refusing to start an unvalidated operation id")
	}
	args := []string{
		"--quiet", "--collect", "--unit=nexus-dns-v1-apply-" + op,
		"--property=Type=oneshot",
		"--property=StandardInput=file:" + candidatePath,
		"--property=EnvironmentFile=" + envPath,
		"--property=TimeoutStartSec=240",
		"--property=UMask=0077",
		"--", l.Driver, "apply", op, expectedIPv4,
	}
	// #nosec G204 -- fixed executable and validated hex/address arguments only;
	// no caller-supplied path, command, or shell is involved.
	cmd := exec.Command(l.SystemdRun, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("apply unit did not start: %v: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
