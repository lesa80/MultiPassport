package exits

import (
	"context"
	"slices"
	"strconv"
	"strings"
)

// The network helper assigns a separate table to each enabled route. The
// destination port is significant: routing without it misses a dport rule.
type gatewayPin struct {
	host, proto, port, table string
	automatic                bool
}

func (c Config) transportPins(id string) []gatewayPin {
	var pins []gatewayPin
	for i, r := range c.ActiveRoutes() {
		if r.Kind == "gateway" && r.Exit == id && r.Port > 0 {
			pins = append(pins, gatewayPin{r.Host, r.Protocol, strconv.Itoa(r.Port), strconv.Itoa(51900 + i), false})
		}
	}
	return pins
}

func (p gatewayPin) matches(host, proto, port, table string) bool {
	return p.proto == proto && p.port == port && p.table == table && (p.host == host || gatewayName(p.host) && !validIP(p.host))
}

// Do not guess a port for an unconnected socket with multiple possible peers.
func udpPin(pins []gatewayPin, peer string) (gatewayPin, bool) {
	var found gatewayPin
	for _, p := range pins {
		if p.proto != "udp" || validIP(p.host) && p.host != peer {
			continue
		}
		if found.port != "" {
			return gatewayPin{}, false
		}
		found = p
	}
	return found, found.port != ""
}

// A local IPC pairing alone is not proof of the route. Additionally require
// the exact TCP gateway table, live source address and selected parent.
func (e Exit) verifiedDesktop(ctx context.Context, all []Link, allowed []string, pins []gatewayPin, established string) string {
	if !slices.ContainsFunc(pins, func(p gatewayPin) bool { return p.proto == "tcp" }) || strings.Contains(established, "cgroup:/system.slice/"+e.Service+"\n") {
		return ""
	}
	owners, err := ReadOwners(ctx)
	if err != nil {
		return ""
	}
	dev, err := ownerDevice(e.Service, owners, all)
	if err != nil {
		return ""
	}
	for _, owner := range owners {
		if owner.Device == dev && owner.Unit == e.Service {
			parent := desktopParent(ctx, owner.Streams, all, pins)
			if parent != dev && slices.Contains(allowed, parent) {
				return parent
			}
		}
	}
	return ""
}
