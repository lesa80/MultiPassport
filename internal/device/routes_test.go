package device

import (
	"context"
	"net/netip"
	"testing"
)

func TestDirectChecks(t *testing.T) {
	media := netip.MustParseAddr("192.0.2.10")
	s := Session{Targets: []Target{
		{Address: "192.0.2.10:10000", Protocol: "udp", LocalInterface: "auto"},
		{Address: "192.0.2.10:443", LocalInterface: "auto"},
		{Address: "media.example.org:0", LocalInterface: "auto"},
		{Address: "10.0.0.7:443", Primary: "vpn"},
		{Address: "192.0.2.20:443", LocalInterface: "ethernet"},
	}}
	ips, dns := s.LocalDestinations("auto")
	if !dns || len(ips) != 1 || !ips[media] {
		t.Fatal(ips, dns)
	}
	servers := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	for _, tc := range []struct{ media, first, second, ok bool }{
		{true, true, false, true}, {true, false, true, true}, {true, false, false, false}, {false, true, true, false},
	} {
		err := VerifyRoutes(ips, dns, servers, func(ip netip.Addr) error {
			if ip == media && tc.media || ip == servers[0] && tc.first || ip == servers[1] && tc.second {
				return nil
			}
			return context.DeadlineExceeded
		})
		if (err == nil) != tc.ok {
			t.Fatal(tc, err)
		}
	}
	if VerifyRoutes(nil, true, nil, nil) == nil {
		t.Fatal("missing physical DNS")
	}
	if VerifyRoutes(nil, false, nil, nil) != nil {
		t.Fatal("no DNS needed")
	}
}

func TestLocalRouteScope(t *testing.T) {
	s := Session{Targets: []Target{
		{Address: "192.0.2.0/24:0", LocalInterface: "wifi"},
		{Address: "[2001:db8::1]:443", LocalInterface: "wifi"},
		{Address: "10.0.0.2:443", LocalInterface: "wifi"},
		{Address: "*.example.org:0", LocalInterface: "ethernet"},
	}}
	ips, dns := s.LocalDestinations("wifi")
	if len(ips) != 1 || !ips[netip.MustParseAddr("192.0.2.1")] || dns {
		t.Fatal(ips, dns)
	}
	s.AllowPrivate = true
	s.Settings = &ClientSettings{IPv6: true}
	if ips, _ := s.LocalDestinations("wifi"); len(ips) != 3 {
		t.Fatal(ips)
	}
	if ips, dns := s.LocalDestinations("ethernet"); len(ips) != 0 || !dns {
		t.Fatal(ips, dns)
	}
}
