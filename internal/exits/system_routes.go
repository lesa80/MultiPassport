package exits

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
)

// A profile contains intent only. Never persist a detected device or DNS answer.
type SystemRoute struct {
	Disabled bool   `json:"disabled,omitempty"`
	Kind     string `json:"kind"`
	Exit     string `json:"exit,omitempty"`
	Via      string `json:"via,omitempty"`
	Host     string `json:"host,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     int    `json:"port,omitempty"`
}

// SystemTarget is a short-lived, independently checked input to the helper.
type SystemTarget struct {
	LinkKey    string   `json:"-"`
	PendingDNS bool     `json:"pendingDNS,omitempty"`
	Kind       string   `json:"kind"`
	Device     string   `json:"device,omitempty"`
	Physical   bool     `json:"physical,omitempty"`
	Addresses  []string `json:"addresses,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	Port       int      `json:"port,omitempty"`
}

func (c Config) ValidateSystemRoutes() error {
	if len(c.SystemRoutes) > 16 {
		return fmt.Errorf("допускается до 16 системных правил")
	}
	parents := map[string]string{}
	keys := map[string]bool{}
	for id, e := range c.Exits {
		parents[id] = e.Transport
	}
	for i, r := range c.SystemRoutes {
		validPort := (r.Protocol == "tcp" || r.Protocol == "udp") && r.Port > 0 && r.Port <= 65535
		key := ""
		switch r.Kind {
		case "return":
			if validPort && r.Via == "" && r.Host == "" && r.Exit == "" {
				key = fmt.Sprintf("return:%s:%d", r.Protocol, r.Port)
			}
		case "dns":
			if e, ok := c.Exits[r.Exit]; ok && e.HTTPProxy == "" && r.Via == "" && r.Host == "" && r.Protocol == "" && r.Port == 0 {
				key = "dns:" + r.Exit
			}
		case "gateway":
			e := c.Exits[r.Exit]
			if e.Type != "vpn" || e.HTTPProxy != "" {
				break
			}
			// A configured peer follows the selected transport, including a reserve.
			if e.Peer != "" {
				if r.Host != "" || r.Via != "" || r.Protocol != "" || r.Port != 0 {
					break
				}
				if _, err := publicPeers([]net.IP{net.ParseIP(e.Peer)}); err != nil {
					return err
				}
				key = "peer:" + e.Peer
				break
			}
			if e.Transport != "" {
				if r.Via != "" {
					break
				}
			} else {
				if _, ok := c.Exits[r.Via]; !ok || c.Exits[r.Via].HTTPProxy != "" {
					break
				}
				if p := parents[r.Exit]; p != "" && p != r.Via {
					return fmt.Errorf("выберите один транспорт для %s", r.Exit)
				}
				parents[r.Exit] = r.Via
			}
			if !validPort {
				break
			}
			if !gatewayName(r.Host) {
				if _, err := publicPeers([]net.IP{net.ParseIP(r.Host)}); err != nil || !validIP(r.Host) {
					break
				}
			}
			key = fmt.Sprintf("gateway:%s:%s:%d", strings.ToLower(r.Host), r.Protocol, r.Port)
		}
		if key == "" || keys[key] {
			return fmt.Errorf("проверьте параметры или повтор системного правила %d", i+1)
		}
		keys[key] = true
	}
	for id := range parents {
		seen := map[string]bool{}
		for p := id; p != ""; p = parents[p] {
			if seen[p] {
				return fmt.Errorf("цикл маршрутов через %s", p)
			}
			seen[p] = true
		}
	}
	return nil
}

// Only enabled rules occupy helper slots and routing table numbers.
func (c Config) ActiveRoutes() []SystemRoute {
	active := make([]SystemRoute, 0, len(c.SystemRoutes))
	for _, r := range c.SystemRoutes {
		if !r.Disabled {
			active = append(active, r)
		}
	}
	return active
}

func (c Config) SystemTargets(ctx context.Context) ([]SystemTarget, error) {
	if err := c.ValidateSystemRoutes(); err != nil {
		return nil, err
	}
	c.SystemRoutes = c.ActiveRoutes()
	out := make([]SystemTarget, len(c.SystemRoutes))
	var all []Link
	var err error
	for i, r := range c.SystemRoutes {
		t := &out[i]
		t.Kind, t.Protocol, t.Port = r.Kind, r.Protocol, r.Port
		if r.Kind == "return" {
			continue
		}
		if all == nil {
			all, err = links(ctx)
			if err != nil {
				return nil, err
			}
		}
		e := c.Exits[r.Exit]
		if r.Kind == "gateway" {
			via := e.Transport
			if via == "" {
				via = r.Via
			}
			if e.Peer != "" {
				t.Kind = "peer"
				t.Protocol = "udp"
				r.Host = e.Peer
			}
			e = c.Exits[via]
		}
		devs, err := e.interfaces(ctx, all)
		if err != nil {
			continue
		}
		for _, dev := range devs {
			if r.Kind == "gateway" && c.Exits[r.Exit].WiFiOnly && !slices.ContainsFunc(all, func(l Link) bool { return l.Device == dev && l.WiFi }) {
				continue
			}
			t.Device = dev
			break
		}
		if t.Device == "" {
			continue
		}
		t.Physical = e.Type == "physical"
		if t.Kind == "gateway" {
			for _, link := range all {
				if link.Device == t.Device {
					t.LinkKey = fmt.Sprintf("%s/%s/%v", link.Device, link.Gateway, link.Addresses)
					break
				}
			}
		}
		if r.Kind == "dns" {
			t.Addresses, err = e.Servers(ctx, t.Device)
		} else if validIP(r.Host) {
			t.Addresses = []string{r.Host}
		} else {
			var ips []net.IP
			ips, err = e.resolveIPv4(ctx, t.Device, r.Host)
			if err == nil {
				t.Addresses, err = publicPeers(ips)
			}
		}
		if err != nil {
			// One missing resolver must not expire unrelated service routes.
			t.Device = ""
			t.Physical = false
			t.Addresses = nil
			t.PendingDNS = true
		}
	}
	return out, nil
}

// Verify the exact table selected for this endpoint. Do not accept an
// arbitrary helper table just because its interface happens to match.
func (c Config) gatewayTable(id string) string {
	host := c.Exits[id].GatewayHost
	if host == "" {
		return ""
	}
	for i, r := range c.ActiveRoutes() {
		if r.Kind == "gateway" && r.Exit == id && strings.EqualFold(host, r.Host) && r.Protocol == "tcp" && r.Port == 443 {
			return fmt.Sprint(51900 + i)
		}
	}
	return GatewayTable
}
