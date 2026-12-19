package packet

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"multipassport.local/v2/internal/device"
)

// Never recycle a synthetic address during the session. An unknown address
// inside the dedicated range must not be treated as a real destination.
type Names struct {
	mu      sync.Mutex
	Pool    netip.Prefix
	next    int
	names   map[string]netip.Addr
	ips     map[netip.Addr]string
	session device.Session
	Full    bool
	ipv6    bool
}

func NewNames(s device.Session, full bool) *Names {
	var seed [2]byte
	rand.Read(seed[:])
	return &Names{ipv6: s.Settings != nil && s.Settings.IPv6, Pool: netip.MustParsePrefix("198.18.0.0/16"), next: int(binary.BigEndian.Uint16(seed[:])), names: map[string]netip.Addr{}, ips: map[netip.Addr]string{}, session: s, Full: full}
}
func (m *Names) Matches(host string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.session.Targets {
		if t.MatchesHost(host) {
			return true
		}
	}
	return false
}
func (m *Names) Allowed(host string) bool {
	if reserved(host) {
		return false
	}
	if _, err := device.Address(host + ":443"); err != nil {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	return (m.Full || m.Matches(host)) && !strings.HasSuffix(host, ".local") && !strings.HasSuffix(host, ".arpa")
}
func (m *Names) Assign(host string) (netip.Addr, bool) {
	if !m.Allowed(host) {
		return netip.Addr{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.names[host]; ok {
		return a, true
	}
	if len(m.ips) >= 65000 {
		return netip.Addr{}, false
	}
	for {
		m.next = (m.next + 1) % 65536
		if m.next < 4 || m.next == 65535 {
			continue
		}
		a := netip.AddrFrom4([4]byte{198, 18, byte(m.next >> 8), byte(m.next)})
		if _, ok := m.ips[a]; ok {
			continue
		}
		m.names[host] = a
		m.ips[a] = host
		return a, true
	}
}
func virtual6(a netip.Addr) netip.Addr {
	v := device.Virtual6.Addr().As16()
	b := a.As4()
	v[14], v[15] = b[2], b[3]
	return netip.AddrFrom16(v)
}
func (m *Names) Destination(address string) (string, bool) {
	hp, err := netip.ParseAddrPort(address)
	if err != nil || hp.Addr().Is4In6() || hp.Addr().Zone() != "" || hp.Addr().Is6() && !m.ipv6 || hp.Port() == 0 {
		return "", false
	}
	if device.Virtual6.Contains(hp.Addr()) {
		v := hp.Addr().As16()
		hp = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, v[14], v[15]}), hp.Port())
	}
	if m.Pool.Contains(hp.Addr()) {
		m.mu.Lock()
		name, ok := m.ips[hp.Addr()]
		m.mu.Unlock()
		if !ok || !m.Allowed(name) {
			return "", false
		}
		_, port, _ := net.SplitHostPort(address)
		return net.JoinHostPort(name, port), true
	}
	a := hp.Addr()
	// A literal private IPv4 address needs both device permission and
	// an explicit IP or subnet match. Port, protocol and app are checked
	// by SelectRule before dialing. Do not expand the scope of split TUN.
	if m.Full && a.Is4() && a.IsPrivate() {
		return address, m.Policy().AllowPrivate && m.Matches(a.String())
	}
	return address, m.Full && (device.ExternalIPv4(a) || device.Public6(a))
}
func (m *Names) Suffixes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var list []string
	set := map[string]bool{}
	for _, t := range m.session.Targets {
		h, _, _ := net.SplitHostPort(t.Address)
		h = strings.TrimPrefix(h, "*.")
		if _, err := netip.ParseAddr(h); err != nil && !strings.Contains(h, "/") && h != "" && !set[h] {
			set[h] = true
			list = append(list, h)
		}
	}
	sort.Strings(list)
	return list
}

func (m *Names) Replace(session device.Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Keep synthetic address assignments stable for cached DNS responses.
	m.session = session
}

func (m *Names) Policy() device.Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}
