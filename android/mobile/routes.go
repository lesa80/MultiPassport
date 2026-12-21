package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"multipassport.local/v2/internal/device"
)

// Use the same VpnService protection and Network binding as direct flows.
// UDP connect selects a route without transmitting any application payload.
func checkRoutes(ctx context.Context, p Platform, s device.Session) error {
	for _, kind := range []string{"auto", "wifi", "ethernet"} {
		ips, dns := s.LocalDestinations(kind)
		if len(ips) == 0 && !dns {
			continue
		}
		name := p.InterfaceName(kind)
		if name == "" {
			if kind != "auto" {
				continue
			}
			return errors.New("Нет физической сети для прямых маршрутов")
		}
		var servers []netip.Addr
		if dns {
			for _, raw := range strings.Fields(p.DnsServers(kind)) {
				if ip, err := netip.ParseAddr(raw); err == nil && ip.IsValid() {
					servers = append(servers, ip)
				}
			}
		}
		dialer := physical(p, kind)
		if err := device.VerifyRoutes(ips, dns, servers, func(ip netip.Addr) error {
			network := "udp4"
			if ip.Is6() {
				network = "udp6"
			}
			conn, err := dialer.DialContext(ctx, network, netip.AddrPortFrom(ip, 53).String())
			if err == nil {
				conn.Close()
			}
			return err
		}); err != nil {
			return fmt.Errorf("Прямые маршруты через %s: %w", name, err)
		}
	}
	return nil
}

func (e *Engine) CheckRoutes() error {
	if e.names == nil {
		return errors.New("TUN не запущен")
	}
	ctx, cancel := context.WithTimeout(e.ctx, 3*time.Second)
	defer cancel()
	return checkRoutes(ctx, e.platform, e.names.Policy())
}

func ProbePaths(root string, p Platform) string {
	if p == nil {
		return "{}"
	}
	result := device.ProbePaths(context.Background(), root, p, func(ctx context.Context, _, host string) ([]netip.Addr, error) {
		return lookup(ctx, p, host, "")
	}, func(c *device.Client) error {
		c.Prepare = func(d *net.Dialer) { d.Control = physical(p, "").Control }
		return nil
	})
	data, _ := json.Marshal(result)
	return string(data)
}
