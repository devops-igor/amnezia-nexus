package xray

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// largeChainRevalidationCertificate builds a CA-signed leaf padded past the
// legacy 8192-byte mirrored handshake budget, returning its DER CA so the test
// pool trusts both the short and the large endpoint.
func largeChainRevalidationCertificate(t *testing.T, domain string) (tls.Certificate, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Large Chain Revalidation CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caBytes, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caBytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	names := make([]string, 0, 400)
	names = append(names, domain, "localhost")
	for i := 0; len(names) < 400; i++ {
		names = append(names, fmt.Sprintf("padding-host-%03d.example.test", i))
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              names,
		IPAddresses:           []net.IP{net.ParseIP("11.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafBytes, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	if len(leafBytes) <= 8*1024 {
		t.Fatalf("large chain fixture leaf = %d bytes, want over the 8192-byte legacy budget", len(leafBytes))
	}
	return tls.Certificate{Certificate: [][]byte{leafBytes}, PrivateKey: leafKey}, caBytes
}

// TestRevalidateSelectedTargetRejectsOverBudgetChainOnEveryAddress proves the
// install preflight refuses a target when any resolved address presents a
// certificate chain over the profile budget, whether it lands on the first or
// a later DNS answer, while an all-short-chain destination still passes.
func TestRevalidateSelectedTargetRejectsOverBudgetChainOnEveryAddress(t *testing.T) {
	const domain = "chain-budget.example.net"
	const serverHost = "192.0.2.210"
	smallCert, roots := revalidationTestCertificate(t, domain)
	largeCert, largeCADER := largeChainRevalidationCertificate(t, domain)
	if !roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: largeCADER})) {
		t.Fatal("append large chain CA")
	}
	small := startRevalidationTLSServer(t, smallCert, nil)
	large := startRevalidationTLSServer(t, largeCert, nil)

	run := func(t *testing.T, largeAddress string) (int, error) {
		t.Helper()
		dialed := 0
		env := targetRevalidationEnv{
			resolveHost: func(context.Context, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("11.0.0.1"), net.ParseIP("11.0.0.2")}, nil
			},
			dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed++
				target := small
				if strings.HasPrefix(addr, largeAddress+":") {
					target = large
				}
				return (&net.Dialer{}).DialContext(ctx, network, target)
			},
			rootCAs: roots,
		}
		err := revalidateSelectedTarget(t.Context(), serverHost, targetScope(domain), compatibleTargetEvidence(domain, []string{"11.0.0.1", "11.0.0.2"}), env)
		return dialed, err
	}

	for _, tc := range []struct {
		name         string
		largeAddress string
	}{
		{name: "second address", largeAddress: "11.0.0.2"},
		{name: "first address", largeAddress: "11.0.0.1"},
	} {
		t.Run("over-budget chain on "+tc.name, func(t *testing.T) {
			dialed, err := run(t, tc.largeAddress)
			if !errors.Is(err, ErrTargetRevalidation) {
				t.Fatalf("error = %v, want ErrTargetRevalidation", err)
			}
			if !strings.Contains(err.Error(), "exceeds the 8192-byte") {
				t.Fatalf("error = %q, want the over-budget chain named", err.Error())
			}
			if dialed != 2 {
				t.Fatalf("preflight dialled %d addresses, want every resolved address probed", dialed)
			}
		})
	}

	t.Run("all short chains pass", func(t *testing.T) {
		dialed, err := run(t, "")
		if err != nil {
			t.Fatalf("short-chain destination refused: %v", err)
		}
		if dialed != 2 {
			t.Fatalf("short-chain preflight dialled %d addresses, want two", dialed)
		}
	})
}
