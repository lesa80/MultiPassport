package device

import "net/netip"

// ExternalIPv4 excludes non-unicast, private, shared and synthetic TUN addresses.
func ExternalIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	b := ip.As4()
	return b[0] != 0 && b[0] < 224 &&
		!(b[0] == 100 && b[1] >= 64 && b[1] <= 127) &&
		!(b[0] == 198 && (b[1] == 18 || b[1] == 19))
}

func ExternalEndpoint(endpoint string) bool {
	a, err := netip.ParseAddrPort(endpoint)
	return err == nil && ExternalIPv4(a.Addr())
}
