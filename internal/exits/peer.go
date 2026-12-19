package exits

import (
	"context"
	"fmt"
	"net"
)

// PeerLink only accepts an uplink from the administrator's profile. Device
// names, next hops and addresses always come from live Linux inventory.
func (c Config) PeerLink(ctx context.Context, parent string, wifiOnly bool) (Link, error) {
	e, ok := c.Exits[parent]
	if !ok || (e.Type != "physical" && (e.Type != "vpn" || e.Address == "" && e.AutoLink == "" || wifiOnly)) {
		return Link{}, fmt.Errorf("недопустимый транспорт %q", parent)
	}
	all, err := links(ctx)
	if err != nil {
		return Link{}, err
	}
	devs, err := e.interfaces(ctx, all)
	if err != nil {
		return Link{}, err
	}
	for _, dev := range devs {
		for _, l := range all {
			if dev != l.Device || !identifier.MatchString(dev) {
				continue
			}
			if l.Physical {
				if (!wifiOnly || l.WiFi) && validIP(l.Gateway) {
					return l, nil
				}
			} else if iface, err := net.InterfaceByName(dev); err == nil && iface.Flags&net.FlagPointToPoint != 0 {
				return l, nil
			}
		}
	}
	return Link{}, fmt.Errorf("нет подходящего интерфейса для %s", parent)
}
