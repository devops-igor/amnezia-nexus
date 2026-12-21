//go:build with_utls

package vless

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// buildRealityTagCertificate returns a self-signed Ed25519 certificate whose
// trailing 64-byte signature field carries hmac-SHA512(authKey, pub) instead of
// an Ed25519 signature. Both are 64 bytes, so overwriting the final signature
// bytes keeps the DER parseable while making the REALITY authentication tag
// match.
func buildRealityTagCertificate(t *testing.T, authKey []byte, tamperLastByte bool) []byte {
	t.Helper()

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "reality-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pubKey, privKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	h := hmac.New(sha512.New, authKey)
	h.Write(pubKey)
	tag := h.Sum(nil)
	if len(tag) != ed25519.SignatureSize {
		t.Fatalf("tag length = %d, want %d", len(tag), ed25519.SignatureSize)
	}
	if tamperLastByte {
		// Leave the tag off by one bit to exercise the mismatch path.
		tag[len(tag)-1] ^= 0x01
	}
	copy(der[len(der)-len(tag):], tag)

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse modified certificate: %v", err)
	}
	if !bytes.Equal(parsed.Signature, tag) {
		t.Fatalf("modified certificate signature does not carry the REALITY tag")
	}
	return der
}

func TestRealityVerifier_AcceptsMatchingHMACTag(t *testing.T) {
	authKey := []byte("0123456789abcdef0123456789abcdef")
	der := buildRealityTagCertificate(t, authKey, false)

	verifier := &realityVerifier{authKey: authKey}
	if err := verifier.VerifyPeerCertificate([][]byte{der}, nil); err != nil {
		t.Fatalf("expected matching REALITY HMAC tag to verify, got: %v", err)
	}
	if !verifier.verified {
		t.Fatal("expected verifier.verified to be true after HMAC match")
	}
}

func TestRealityVerifier_RejectsMismatchedHMACTag(t *testing.T) {
	authKey := []byte("0123456789abcdef0123456789abcdef")
	cases := []struct {
		name   string
		key    []byte
		tamper bool
	}{
		{name: "wrong auth key", key: []byte("fedcba9876543210fedcba9876543210")},
		{name: "one bit different", key: authKey, tamper: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			der := buildRealityTagCertificate(t, authKey, tc.tamper)

			verifier := &realityVerifier{authKey: tc.key}
			if err := verifier.VerifyPeerCertificate([][]byte{der}, nil); err == nil {
				t.Fatal("expected mismatched REALITY HMAC tag to fail verification")
			}
			if verifier.verified {
				t.Fatal("verifier must not mark a mismatched HMAC tag as verified")
			}
		})
	}
}
