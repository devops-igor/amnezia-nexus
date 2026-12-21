package geodb

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func TestGeoDB_Embedded(t *testing.T) {
	db, err := DefaultGeoDB()
	if err != nil {
		t.Fatalf("DefaultGeoDB failed: %v", err)
	}

	if len(db.ranges) < 300000 {
		t.Errorf("expected > 300,000 ranges in embedded GeoDB, got %d", len(db.ranges))
	}

	// 1.1.1.1 should be Cloudflare AS13335
	asn, country, found := db.Lookup(net.ParseIP("1.1.1.1"))
	if !found {
		t.Fatalf("failed to look up 1.1.1.1")
	}
	if asn != 13335 {
		t.Errorf("expected ASN 13335 for 1.1.1.1, got %d", asn)
	}
	if country == "" {
		t.Errorf("expected non-empty country for 1.1.1.1")
	}

	// 8.8.8.8 should be Google AS15169
	asnG, _, foundG := db.Lookup(net.ParseIP("8.8.8.8"))
	if !foundG || asnG != 15169 {
		t.Errorf("expected AS15169 for 8.8.8.8, got %d (found=%v)", asnG, foundG)
	}
}

func TestGeoDB_EmbeddedFrankfurtAllocationCountries(t *testing.T) {
	db, err := DefaultGeoDB()
	if err != nil {
		t.Fatalf("DefaultGeoDB failed: %v", err)
	}

	// 45.157.116.0/23 is registered to AS35661 with country DE and
	// 45.157.118.0/23 with country NL. The covering 45.157.116.0/22 record
	// reported both as FR before the corrected table split it in two. The
	// records immediately before and after the /22 are controls: they must
	// keep their own origin ASN and country.
	tests := []struct {
		address string
		asn     uint32
		country string
	}{
		{address: "45.157.115.255", asn: 39855, country: "US"}, // control: before the /22
		{address: "45.157.116.0", asn: 35661, country: "DE"},   // start of 45.157.116.0/23
		{address: "45.157.116.240", asn: 35661, country: "DE"}, // inside 45.157.116.0/23
		{address: "45.157.117.255", asn: 35661, country: "DE"}, // end of 45.157.116.0/23
		{address: "45.157.118.0", asn: 35661, country: "NL"},   // start of 45.157.118.0/23
		{address: "45.157.119.255", asn: 35661, country: "NL"}, // end of 45.157.118.0/23
		{address: "45.157.120.0", asn: 60781, country: "NL"},   // control: after the /22
	}
	for _, tt := range tests {
		asn, country, found := db.Lookup(net.ParseIP(tt.address))
		if !found {
			t.Errorf("%s: no embedded range covers the address", tt.address)
			continue
		}
		if asn != tt.asn || country != tt.country {
			t.Errorf("%s: got AS%d %q, want AS%d %q", tt.address, asn, country, tt.asn, tt.country)
		}
	}
}

func TestLoadGeoDBGz_DecodesSingleRecord(t *testing.T) {
	record := make([]byte, 14)
	binary.BigEndian.PutUint32(record[0:4], 0x0A000000) // 10.0.0.0
	binary.BigEndian.PutUint32(record[4:8], 0x0A0000FF) // 10.0.0.255
	binary.BigEndian.PutUint32(record[8:12], 64500)
	copy(record[12:14], "US")

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(record); err != nil {
		t.Fatalf("write gzip payload: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}

	db, err := LoadGeoDBGz(buf.Bytes())
	if err != nil {
		t.Fatalf("LoadGeoDBGz failed: %v", err)
	}
	asn, country, found := db.Lookup(net.ParseIP("10.0.0.42"))
	if !found || asn != 64500 || country != "US" {
		t.Fatalf("lookup got asn=%d country=%q found=%v, want 64500/US/found", asn, country, found)
	}
}

func TestLoadGeoDBGz_RejectsOversizedPayload(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(make([]byte, maxGeoDBDecompressedBytes+1)); err != nil {
		t.Fatalf("write oversized gzip payload: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}

	if db, err := LoadGeoDBGz(buf.Bytes()); err == nil {
		t.Fatalf("expected oversized payload to be rejected, got GeoDB with %d ranges", len(db.ranges))
	} else if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected overflow error, got: %v", err)
	}
}

func TestGeoDB_ValidateGeoProximity(t *testing.T) {
	ranges := []IPRange{
		{
			StartIP: 0x0A000000, // 10.0.0.0
			EndIP:   0x0A0000FF, // 10.0.0.255
			ASN:     100,
			Country: [2]byte{'D', 'E'},
		},
		{
			StartIP: 0x0A000100, // 10.0.1.0
			EndIP:   0x0A0001FF, // 10.0.1.255
			ASN:     200,
			Country: [2]byte{'D', 'E'},
		},
		{
			StartIP: 0x0A000200, // 10.0.2.0
			EndIP:   0x0A0002FF, // 10.0.2.255
			ASN:     300,
			Country: [2]byte{'S', 'E'},
		},
		{
			StartIP: 0x0A000300, // 10.0.3.0
			EndIP:   0x0A0003FF, // 10.0.3.255
			ASN:     13335,      // Cloudflare Anycast CDN
			Country: [2]byte{'U', 'S'},
		},
	}

	db := NewGeoDBFromRanges(ranges)
	serverIP := net.ParseIP("10.0.0.50") // DE, ASN 100

	// Case 1: Same country (DE), different ASN (200) -> PASS
	candSameCountry := net.ParseIP("10.0.1.50")
	passed, _, _, _, _, _ := db.ValidateGeoProximity(serverIP, candSameCountry)
	if !passed {
		t.Errorf("expected same country to pass")
	}

	// Case 2: Different country (SE), non-CDN ASN (300) -> FAIL
	candDiffCountry := net.ParseIP("10.0.2.50")
	passed, _, _, _, _, reason := db.ValidateGeoProximity(serverIP, candDiffCountry)
	if passed {
		t.Errorf("expected different country non-CDN to fail")
	}
	if reason == "" {
		t.Errorf("expected explanation reason on failure")
	}

	// Case 3: Different country (US), but Cloudflare CDN (AS13335) -> PASS
	candCloudflare := net.ParseIP("10.0.3.50")
	passed, _, _, _, _, _ = db.ValidateGeoProximity(serverIP, candCloudflare)
	if !passed {
		t.Errorf("expected Cloudflare CDN candidate to pass geo filter")
	}
}
