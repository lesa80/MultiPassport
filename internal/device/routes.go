package device

import (
	"fmt"
	"net"
	"net/netip"
)

// LocalDestinations returns literal route samples and whether names need physical DNS.
func (s Session) LocalDestinations(kind string) (map[netip.Addr]bool, bool) {
	ips := make(map[netip.Addr]bool)
	needsDNS := false
	for _, t := range s.Targets {
		if t.LocalInterface != kind {
			continue
		}
		host, _, err := net.SplitHostPort(t.Address)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			prefix, err := netip.ParsePrefix(host)
			if err != nil {
				needsDNS = true
				continue
			}
			// Check a representative host, not the network address.
			ip = prefix.Masked().Addr()
			if prefix.Bits() < ip.BitLen() {
				ip = ip.Next()
			}
		}
		if !ip.IsGlobalUnicast() {
			continue
		}
		if ip.IsPrivate() && !s.AllowPrivate || ip.Is6() && (s.Settings == nil || !s.Settings.IPv6) {
			continue
		}
		ips[ip] = true
	}
	return ips, needsDNS
}

// VerifyRoutes requires all explicit IP routes and any one physical resolver.
func VerifyRoutes(ips map[netip.Addr]bool, needsDNS bool, servers []netip.Addr, probe func(netip.Addr) error) error {
	for ip := range ips {
		if err := probe(ip); err != nil {
			return fmt.Errorf("нет пути к %s: %w", ip, err)
		}
	}
	if needsDNS {
		for _, ip := range servers {
			if probe(ip) == nil {
				return nil
			}
		}
		return fmt.Errorf("нет маршрута к DNS физической сети")
	}
	return nil
}
