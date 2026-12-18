package device

import (
	"net"
	"net/netip"
	"strings"
)

// ValidPattern accepts canonical CONNECT destinations and leftmost DNS
// wildcards. A suffix never grants its apex or a numeric IP.
func ValidPattern(pattern string) bool {
	suffix, wild := strings.CutPrefix(pattern, "*.")
	address, err := Address(suffix)
	if err != nil || address != suffix {
		return false
	}
	if !wild {
		return true
	}
	host, _, _ := net.SplitHostPort(suffix)
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return strings.ContainsAny(last, "abcdefghijklmnopqrstuvwxyz")
}

func (t Target) MatchesHost(host string) bool {
	pattern, _, err := net.SplitHostPort(t.Address)
	if err != nil || pattern == "" {
		return false
	}
	if strings.Contains(pattern, "/") {
		prefix, err := netip.ParsePrefix(pattern)
		ip, e := netip.ParseAddr(host)
		return err == nil && e == nil && prefix.Contains(ip)
	}
	if !strings.HasPrefix(pattern, "*.") {
		return pattern == host
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	return len(host) > len(pattern)-1 && strings.HasSuffix(host, pattern[1:])
}

// An empty host (:0 or :port) is a routing preference for a named app only.
// It must never claim a DNS suffix or protect every host on the device.
func (t Target) AppOnly() bool { return strings.HasPrefix(t.Address, ":") }

// SelectRule uses the same ordered grants on the gateway and on the Mac.
// A protected destination cannot fall through to an app or the public queue.
func SelectRule[T any](rules []T, target func(T) Target, addr, app, network string, identity *AppIdentity) (index int, protected bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !ValidNetwork(network) {
		return -1, true
	}
	candidate := -1
	for i, rule := range rules {
		t := target(rule)
		if !t.AppOnly() {
			if !t.MatchesHost(host) {
				continue
			}
			protected = true
		} else if t.App == "" || candidate >= 0 {
			continue
		}
		if t.Protocol != "" && t.Protocol != network[:3] {
			continue
		}
		if t.AppMatch != nil {
			if !t.AppMatch.Matches(identity) {
				continue
			}
		} else if t.App != "" && t.App != app {
			continue
		}
		_, want, err := net.SplitHostPort(t.Address)
		if err != nil || want != "0" && want != port {
			continue
		}
		if !t.AppOnly() {
			return i, true
		}
		candidate = i
	}
	if protected {
		return -1, true
	}
	return candidate, false
}

// App-only rules may route only traffic already allowed outside address rules.
func PublicAllowed(addr, network string, publicTCP bool, settings *ClientSettings) bool {
	if !publicTCP || !ValidNetwork(network) {
		return false
	}
	udp, v6 := network[:3] == "udp", network[3] == '6'
	if (udp || v6) && (settings == nil || settings.Scope == "proxy" || udp && settings.UDP != "all" || v6 && !settings.IPv6) {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	ip, ipErr := netip.ParseAddr(host)
	return err == nil && (ipErr != nil || !ip.IsPrivate())
}

func (t Target) Matches(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	_, expect, _ := net.SplitHostPort(t.Address)
	return (expect == "0" || port == expect) && t.MatchesHost(host)
}
