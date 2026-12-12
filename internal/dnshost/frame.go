// Package dnshost implements the restricted host-side entry point for the
// native DNS pilot: exactly one v1 frame on stdin and one typed reply on
// stdout. It owns framing, admission, and receipt reads over the existing
// host DNS driver; it never accepts a path, command, or operation name from
// the caller.
package dnshost

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// MaxHeader is the v1 header limit including the terminating LF.
	MaxHeader = 256
	// MaxCandidate is the largest accepted candidate text in bytes.
	MaxCandidate = 65536
	// MaxIntents is the provisional admitted-record cap for the pilot.
	MaxIntents = 64

	frameVersion = "NEXUS-DNS/1"
)

var (
	tokenPattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	lengthPattern = regexp.MustCompile(`^[1-9][0-9]{0,5}$`)

	ErrFrame = errors.New("invalid v1 frame")
)

// Frame is one complete, digest-verified v1 request.
type Frame struct {
	Kind            string
	RequestID       string
	Incarnation     string
	OperationID     string
	BaseToken       string
	CandidateSHA256 string
	ExpectedIPv4    string
	Length          int
	Candidate       []byte
}

// ReadFrame reads and verifies one frame. It consumes exactly the declared
// bytes, requires EOF afterwards, and gives a malformed frame no effect: the
// caller must not admit anything when this returns an error.
func ReadFrame(r io.Reader) (Frame, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, MaxHeader+1+MaxCandidate+1), MaxHeader+1)
	header, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return Frame{}, fmt.Errorf("%w: unreadable header", ErrFrame)
	}
	if len(header) > MaxHeader || !strings.HasSuffix(header, "\n") {
		return Frame{}, fmt.Errorf("%w: header exceeds %d bytes or lacks LF", ErrFrame, MaxHeader)
	}
	frame, err := parseHeader(strings.TrimSuffix(header, "\n"))
	if err != nil {
		return Frame{}, err
	}
	if frame.Kind == "submit" {
		if err := frame.readCandidate(br); err != nil {
			return Frame{}, err
		}
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		return Frame{}, fmt.Errorf("%w: trailing bytes after the declared frame", ErrFrame)
	}
	return frame, nil
}

// parseHeader splits the header into its fixed fields and validates the
// correlation identity, the enrolled target shape, and the submit length.
func parseHeader(line string) (Frame, error) {
	fields, err := headerFields(line)
	if err != nil {
		return Frame{}, err
	}
	frame := Frame{
		Kind: fields[1], RequestID: fields[2], Incarnation: fields[3], OperationID: fields[4],
		BaseToken: fields[5], CandidateSHA256: fields[6], ExpectedIPv4: fields[7],
	}
	if !frame.validCorrelation() {
		return Frame{}, fmt.Errorf("%w: invalid correlation field", ErrFrame)
	}
	if err := frame.validateTarget(); err != nil {
		return Frame{}, err
	}
	if frame.Kind == "submit" {
		if err := frame.parseLength(fields[8]); err != nil {
			return Frame{}, err
		}
	}
	return frame, nil
}

// headerFields enforces the exact field count for the two kinds and refuses
// empty fields, so a doubled space cannot smuggle a shorter header.
func headerFields(line string) ([]string, error) {
	fields := strings.Split(line, " ")
	for _, field := range fields {
		if field == "" {
			return nil, fmt.Errorf("%w: empty header field", ErrFrame)
		}
	}
	if fields[0] != frameVersion {
		return nil, fmt.Errorf("%w: unsupported frame version", ErrFrame)
	}
	if len(fields) < 2 {
		return nil, fmt.Errorf("%w: missing operation kind", ErrFrame)
	}
	switch fields[1] {
	case "submit":
		if len(fields) != 9 {
			return nil, fmt.Errorf("%w: wrong field count", ErrFrame)
		}
	case "receipt":
		if len(fields) != 8 {
			return nil, fmt.Errorf("%w: wrong field count", ErrFrame)
		}
	default:
		return nil, fmt.Errorf("%w: unknown operation kind", ErrFrame)
	}
	return fields, nil
}

func (f Frame) validCorrelation() bool {
	if f.RequestID == f.OperationID {
		return false
	}
	for _, value := range []string{f.RequestID, f.Incarnation, f.OperationID, f.BaseToken} {
		if !tokenPattern.MatchString(value) {
			return false
		}
	}
	return digestPattern.MatchString(f.CandidateSHA256)
}

func (f Frame) validateTarget() error {
	ip, err := netip.ParseAddr(f.ExpectedIPv4)
	if err != nil || !ip.Is4() || ip.String() != f.ExpectedIPv4 {
		return fmt.Errorf("%w: expected_ipv4 is not canonical dotted decimal", ErrFrame)
	}
	return nil
}

func (f *Frame) parseLength(field string) error {
	if !lengthPattern.MatchString(field) {
		return fmt.Errorf("%w: invalid declared length", ErrFrame)
	}
	f.Length = decimal(field)
	if f.Length > MaxCandidate {
		return fmt.Errorf("%w: declared length exceeds the candidate cap", ErrFrame)
	}
	return nil
}

// decimal parses a validated decimal string of at most six digits.
func decimal(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func (f *Frame) readCandidate(br *bufio.Reader) error {
	body := make([]byte, f.Length)
	if _, err := io.ReadFull(br, body); err != nil {
		return fmt.Errorf("%w: incomplete candidate body", ErrFrame)
	}
	digest := sha256.Sum256(body)
	if hex.EncodeToString(digest[:]) != f.CandidateSHA256 {
		return fmt.Errorf("%w: candidate digest mismatch", ErrFrame)
	}
	if !utf8.Valid(body) || len(body) == 0 || len(body) > MaxCandidate {
		return fmt.Errorf("%w: candidate is not bounded UTF-8 text", ErrFrame)
	}
	if strings.ContainsRune(string(body), 0) || strings.ContainsRune(string(body), utf8.RuneError) {
		return fmt.Errorf("%w: candidate contains NUL or U+FFFD", ErrFrame)
	}
	f.Candidate = body
	return nil
}
