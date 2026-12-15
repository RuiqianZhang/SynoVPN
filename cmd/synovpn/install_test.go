package main

import (
	"net"
	"net/netip"
	"testing"
)

func TestPoolOverlap(t *testing.T) {
	_, addr, _ := net.ParseCIDR("10.77.0.10/23")
	for _, v := range []struct {
		network  string
		conflict bool
	}{
		{"10.77.1.0/24", true}, {"10.77.0.0/16", true}, {"10.77.2.0/24", false},
	} {
		err := checkPool(netip.MustParsePrefix(v.network), []net.Addr{addr})
		if (err != nil) != v.conflict {
			t.Errorf("%s: %v", v.network, err)
		}
	}
}
