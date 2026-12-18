package exits

import (
	"context"
	"errors"
	"multipassport.local/v2/internal/device"
	"net"
	"net/netip"
)

type addressFilter struct {
	private bool
	local   map[netip.Addr]bool
}
type filterKey struct{}

// RestrictTargets confines device sessions to checked destinations even when
// DNS changes between attempts. It does not change trusted local probes.
func RestrictTargets(ctx context.Context, private bool) (context.Context, error) {
	ips, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	filter := addressFilter{private: private, local: map[netip.Addr]bool{}}
	for _, a := range ips {
		if p, e := netip.ParsePrefix(a.String()); e == nil {
			filter.local[p.Addr().Unmap()] = true
		}
	}
	return context.WithValue(ctx, filterKey{}, filter), nil
}
func (f addressFilter) allows(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || f.local[ip] || ip.Zone() != "" {
		return false
	}
	if ip.Is6() {
		// Only native global unicast or an explicitly authorized ULA. Avoid
		// translated/transition prefixes and the local virtual DNS pool.
		return device.Public6(ip) || f.private && ip.IsPrivate() && !device.Virtual6.Contains(ip)
	}
	b := ip.As4()
	if b[0] == 0 || b[0] >= 224 || b[0] == 100 && b[1] >= 64 && b[1] <= 127 || b[0] == 198 && (b[1] == 18 || b[1] == 19) {
		return false
	}
	return !ip.IsPrivate() || f.private
}
func checkIP(ctx context.Context, ip net.IP) error {
	if f, ok := ctx.Value(filterKey{}).(addressFilter); ok {
		if addr, valid := netip.AddrFromSlice(ip); !valid || !f.allows(addr) {
			return errors.New("адрес назначения запрещён")
		}
	}
	return nil
}
