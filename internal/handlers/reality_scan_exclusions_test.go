package handlers

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

func TestScanRealitySNIManagedAliasesAndExclusions(t *testing.T) {
	excluded, err := parseScanExclusions([]string{"3001:1::/48", "::ffff:11.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	v4 := netip.AddrFrom4([4]byte{11, 0, 0, 2})
	v6 := netip.MustParseAddr("3001:2::1")
	hosts := []string{"[3001:3::1]:443", "managed.example.test:22"}
	excluded, err = resolveScanInfrastructure(t.Context(), hosts, excluded, func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family != "ip" || host != "managed.example.test" {
			t.Fatalf("wrong managed hostname lookup: %s %s", family, host)
		}
		return []netip.Addr{v4, v6}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []netip.Addr{v4, v6, netip.MustParseAddr("3001:3::1"), netip.MustParseAddr("3001:1::5"), netip.AddrFrom4([4]byte{11, 0, 0, 1})} {
		if scanner.DestinationAllowed(addr, excluded) {
			t.Fatalf("managed address %v was not excluded", addr)
		}
	}
	if !scanner.DestinationAllowed(v4.Next(), excluded) {
		t.Fatal("unmanaged peer was unexpectedly excluded")
	}
	if _, err := parseScanExclusions([]string{"not-a-network"}); err == nil {
		t.Fatal("malformed exclusion must fail closed")
	}
	for _, addrs := range [][]netip.Addr{nil, slices.Repeat([]netip.Addr{v6}, 65)} {
		if _, err := resolveScanInfrastructure(t.Context(), hosts, nil, func(context.Context, string, string) ([]netip.Addr, error) {
			return addrs, nil
		}); err == nil {
			t.Fatalf("incomplete managed inventory with %d answers must fail closed", len(addrs))
		}
	}
	if _, err := resolveScanInfrastructure(t.Context(), hosts, nil, func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("offline fixture")
	}); err == nil {
		t.Fatal("a failed managed DNS lookup must not drop the exclusion")
	}
}
