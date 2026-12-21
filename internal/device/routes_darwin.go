package device

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
)

// CheckLocalRoutes runs after throughTUN, when scoped routes should exist.
// Connecting a UDP socket asks Darwin to select a route. Never write to it:
// reaching a remote service is not a requirement for starting the tunnel.
func (s Session) CheckLocalRoutes(ctx context.Context) error {
	var dns []byte
	for _, kind := range []string{"auto", "wifi", "ethernet"} {
		ips, needsDNS := s.LocalDestinations(kind)
		if len(ips) == 0 && !needsDNS {
			continue
		}
		nic, err := localInterface(ctx, kind, "udp4")
		if err != nil {
			// A rule pinned to an unplugged secondary adapter stays unavailable.
			// Do not send it through another network or block unrelated rules.
			if kind != "auto" && ctx.Err() == nil {
				continue
			}
			return err
		}
		var servers []netip.Addr
		if needsDNS {
			if dns == nil {
				dns, err = exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
				if err != nil {
					return fmt.Errorf("не удалось прочитать DNS физической сети: %w", err)
				}
			}
			servers = scopedServers(string(dns), nic.Name)
		}
		d := physicalDialer(nic)
		err = VerifyRoutes(ips, needsDNS, servers, func(ip netip.Addr) error {
			network := "udp4"
			if ip.Is6() {
				network = "udp6"
			}
			c, err := d.DialContext(ctx, network, netip.AddrPortFrom(ip, 53).String())
			if err == nil {
				c.Close()
			}
			return err
		})
		if err != nil {
			return fmt.Errorf("прямые маршруты через %s: %w", nic.Name, err)
		}
	}
	return nil
}
