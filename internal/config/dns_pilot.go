package config

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// DNSPilotEnrollment is one startup reservation, never loaded from the server
// database or backups. The zero value reserves nothing.
type DNSPilotEnrollment struct {
	ServerID             int64
	Host                 string
	Port                 int
	User                 string
	ClientKeyFingerprint string
	HostKeyPin           string
	Incarnation          string
}

var (
	pilotDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	pilotAccount  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	pilotToken    = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

func canonicalPilotHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == "" && addr.String() == host
	}
	if len(host) > 253 || !strings.ContainsAny(host, "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !pilotDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func pilotFingerprint(value string) bool {
	encoded, ok := strings.CutPrefix(value, "SHA256:")
	if !ok || len(encoded) != 43 {
		return false
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(decoded) == 32
}

// Valid checks a nonempty binding without normalizing any authority value.
// The account is not restricted: root is a valid enrolled account for this
// pilot, on the same terms as any other.
func (e DNSPilotEnrollment) Valid() bool {
	return e.ServerID > 0 && e.Port > 0 && e.Port <= 65535 && canonicalPilotHost(e.Host) &&
		pilotAccount.MatchString(e.User) && pilotFingerprint(e.ClientKeyFingerprint) &&
		pilotFingerprint(e.HostKeyPin) && pilotToken.MatchString(e.Incarnation)
}

func loadDNSPilotEnrollment() (DNSPilotEnrollment, error) {
	e := DNSPilotEnrollment{
		Host: os.Getenv("DNS_PILOT_HOST"), User: os.Getenv("DNS_PILOT_USER"),
		ClientKeyFingerprint: os.Getenv("DNS_PILOT_CLIENT_KEY_FINGERPRINT"),
		HostKeyPin:           os.Getenv("DNS_PILOT_HOST_KEY_PIN"),
		Incarnation:          os.Getenv("DNS_PILOT_INCARNATION"),
	}
	row, port := os.Getenv("DNS_PILOT_SERVER_ID"), os.Getenv("DNS_PILOT_PORT")
	if e == (DNSPilotEnrollment{}) && row == "" && port == "" {
		return e, nil
	}
	e.ServerID, _ = strconv.ParseInt(row, 10, 64) // The canonical round trip rejects parse errors.
	e.Port, _ = strconv.Atoi(port)
	if strconv.FormatInt(e.ServerID, 10) != row || strconv.Itoa(e.Port) != port || !e.Valid() {
		return DNSPilotEnrollment{}, errors.New("incomplete or malformed DNS_PILOT enrollment")
	}
	return e, nil
}
