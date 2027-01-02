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
		{address: "45.157.118.150", asn: 35661, country: "NL"}, // inside 45.157.118.0/23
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

func TestGeoDB_EmbeddedGigahostCountryCorrection(t *testing.T) {
	db, err := DefaultGeoDB()
	if err != nil {
		t.Fatalf("DefaultGeoDB failed: %v", err)
	}

	// The AS56655 operator geofeed lists 45.88.200.0/24, 45.88.201.0/24 and
	// 45.88.202.0/24 as NO. The refreshed upstream snapshot carries NO for
	// 45.88.200.0-45.88.202.255. The records immediately before and after the
	// range are controls: they must keep their own origin ASN and country, and
	// the gap after the range must stay uncovered because 45.88.203.0/24 is not
	// announced.
	tests := []struct {
		address string
		asn     uint32
		country string
		found   bool
	}{
		{address: "45.88.196.0", asn: 47583, country: "LT", found: true},   // control: preceding record start
		{address: "45.88.199.255", asn: 47583, country: "LT", found: true}, // control: preceding record end
		{address: "45.88.200.0", asn: 56655, country: "NO", found: true},   // corrected record start
		{address: "45.88.201.0", asn: 56655, country: "NO", found: true},
		{address: "45.88.201.238", asn: 56655, country: "NO", found: true}, // reported server
		{address: "45.88.202.255", asn: 56655, country: "NO", found: true}, // corrected record end
		{address: "45.88.203.0", found: false},                             // gap after the corrected record
		{address: "45.88.207.255", found: false},                           // gap after the corrected record
		{address: "45.88.208.0", asn: 212667, country: "RU", found: true},  // control: following record start
	}
	for _, tt := range tests {
		asn, country, found := db.Lookup(net.ParseIP(tt.address))
		if found != tt.found {
			t.Errorf("%s: found=%v, want %v", tt.address, found, tt.found)
			continue
		}
		if !found {
			continue
		}
		if asn != tt.asn || country != tt.country {
			t.Errorf("%s: got AS%d %q, want AS%d %q", tt.address, asn, country, tt.asn, tt.country)
		}
	}

	// Pin the exact boundaries of the corrected record itself.
	target := binary.BigEndian.Uint32(net.ParseIP("45.88.201.238").To4())
	var corrected *IPRange
	for i := range db.ranges {
		if db.ranges[i].StartIP <= target && db.ranges[i].EndIP >= target {
			corrected = &db.ranges[i]
			break
		}
	}
	if corrected == nil {
		t.Fatal("no embedded range covers 45.88.201.238")
	}
	if corrected.StartIP != 0x2d58c800 || corrected.EndIP != 0x2d58caff {
		t.Errorf("corrected range is %08x-%08x, want 2d58c800-2d58caff", corrected.StartIP, corrected.EndIP)
	}
	if corrected.ASN != 56655 || string(corrected.Country[:]) != "NO" {
		t.Errorf("corrected record is AS%d %q, want AS56655 %q", corrected.ASN, string(corrected.Country[:]), "NO")
	}
}

func TestGeoDB_EmbeddedUnknownAndUnroutedAddresses(t *testing.T) {
	db, err := DefaultGeoDB()
	if err != nil {
		t.Fatalf("DefaultGeoDB failed: %v", err)
	}

	// A routed record whose upstream country is unknown keeps the record with
	// the "--" country field, so Lookup reports found=true and an empty country
	// instead of guessing a neighbour's country.
	asn, country, found := db.Lookup(net.ParseIP("2.26.176.0"))
	if !found || asn != 4593 || country != "" {
		t.Errorf("2.26.176.0: got AS%d %q found=%v, want AS4593 \"\" found=true", asn, country, found)
	}
	target := binary.BigEndian.Uint32(net.ParseIP("2.26.176.0").To4())
	for i := range db.ranges {
		if db.ranges[i].StartIP <= target && db.ranges[i].EndIP >= target {
			if db.ranges[i].Country != [2]byte{'-', '-'} {
				t.Errorf("2.26.176.0 record country bytes = %q, want \"--\"", db.ranges[i].Country)
			}
			break
		}
	}

	// Unrouted upstream ranges (ASN 0, country None) are not stored: an address
	// no source can classify stays absent rather than carrying a guessed value.
	for _, address := range []string{"1.0.1.0", "1.0.8.1"} {
		if _, _, found := db.Lookup(net.ParseIP(address)); found {
			t.Errorf("%s: unrouted address must not have a GeoDB record", address)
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
