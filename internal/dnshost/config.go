package dnshost

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Fixed host paths. Nothing here comes from the frame or the caller.
const (
	ConfigPath = "/etc/nexus-dns-v1/config"
	StateDir   = "/var/lib/nexus-dns-v1"
	ResultsDir = "/var/lib/nexus-dns-v3/results"
	DriverPath = "/usr/local/sbin/nexus-dns-v3"
	SystemdRun = "/usr/bin/systemd-run"
)

var accountPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// LoadConfig reads the root-owned enrollment. It refuses unknown, duplicated,
// or malformed keys rather than defaulting any authority value.
func LoadConfig(path string) (Config, error) {
	cfg := Config{StateDir: StateDir, ResultsDir: ResultsDir}
	raw, err := os.ReadFile(path) // #nosec G304 -- caller passes the fixed enrollment path
	if err != nil {
		return cfg, err
	}
	values, err := parseEnrollment(raw)
	if err != nil {
		return cfg, err
	}
	cfg.Incarnation, cfg.BaseToken = values["incarnation"], values["token"]
	cfg.GrantUser = values["grant_user"]
	cfg.GrantUID, err = strconv.Atoi(values["grant_uid"])
	if err != nil {
		return cfg, fmt.Errorf("incomplete or malformed enrollment")
	}
	if err := cfg.validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func parseEnrollment(raw []byte) (map[string]string, error) {
	values := make(map[string]string, 4)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || values[key] != "" {
			return nil, fmt.Errorf("malformed or duplicated enrollment key")
		}
		values[key] = value
	}
	return values, scanner.Err()
}

func (c Config) validate() error {
	if !tokenPattern.MatchString(c.Incarnation) || !tokenPattern.MatchString(c.BaseToken) {
		return fmt.Errorf("store enrollment is not a 128-bit lowercase hex token")
	}
	if !accountPattern.MatchString(c.GrantUser) || c.GrantUser == "root" || c.GrantUID <= 0 {
		return fmt.Errorf("grant account is not a fixed non-root account")
	}
	return nil
}

// CheckGrant binds the invocation to the authenticated local principal: sudo's
// own record of the invoking account, never a value from the frame or an
// SSH-supplied variable. The caller supplies the effective uid and environment
// so the decision is testable without root.
func CheckGrant(cfg Config, euid int, getenv func(string) string) error {
	if euid != 0 {
		return fmt.Errorf("the helper must run through its root grant")
	}
	if getenv("SUDO_USER") != cfg.GrantUser || getenv("SUDO_UID") != strconv.Itoa(cfg.GrantUID) {
		return fmt.Errorf("invoking principal is not the enrolled account")
	}
	return nil
}
