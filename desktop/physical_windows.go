package main

import (
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"io"
	"math/bits"
	"multipassport.local/v2/internal/device"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// Re-evaluate routes at dial time after roaming. Never use another VPN as
// transport and never make a host route on someone else's interface.
func physical(target netip.Addr, kind string) (*ip.MibIfRow2, error) {
	family := ip.AddressFamily(windows.AF_INET)
	if target.Is6() {
		family = windows.AF_INET6
	}
	routes, err := ip.GetIPForwardTable2(family)
	if err != nil {
		return nil, err
	}
	var best *ip.MibIfRow2
	var cost uint64
	length := -1
	for _, r := range routes {
		prefix := r.DestinationPrefix.Prefix()
		if !prefix.Contains(target) || prefix.Bits() < length || r.Loopback {
			continue
		}
		nic, e := r.InterfaceLUID.Interface()
		if e != nil || nic.OperStatus != ip.IfOperStatusUp || nic.InterfaceAndOperStatusFlags&ip.IAOSFHardwareInterface == 0 {
			continue
		}
		wifi, lan := nic.Type == ip.IfTypeIEEE80211, nic.Type == ip.IfTypeEthernetCSMACD
		if !wifi && !lan || kind == "wifi" && !wifi || kind == "ethernet" && !lan {
			continue
		}
		config, e := r.InterfaceLUID.IPInterface(family)
		if e != nil {
			continue
		}
		score := uint64(config.Metric) + uint64(r.Metric)
		if prefix.Bits() > length || score < cost {
			best = nic
			cost = score
			length = prefix.Bits()
		}
	}
	if best == nil {
		return nil, errors.New("Не найден физический маршрут через Wi-Fi или Ethernet")
	}
	return best, nil
}
func bindTo(index uint32) func(string, string, syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		var opt error
		err := c.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				opt = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31, int(index))
			} else {
				opt = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(bits.ReverseBytes32(index)))
			}
		})
		if err != nil {
			return err
		}
		return opt
	}
}

func configureWindows(c *device.Client) error {
	hp, e := netip.ParseAddrPort(c.Endpoint)
	if e != nil {
		return e
	}
	c.Prepare = func(d *net.Dialer) {
		d.Control = func(n, a string, s syscall.RawConn) error {
			nic, e := physical(hp.Addr(), "auto")
			if e != nil {
				return e
			}
			return bindTo(nic.InterfaceIndex)(n, a, s)
		}
	}
	c.DialLocal = localWindows
	c.DNSCache = &device.FamilyCache{}
	return nil
}

func physicalDNS(ctx context.Context, nic *ip.MibIfRow2, proto string) (net.Conn, error) {
	servers, err := nic.InterfaceLUID.DNS()
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 3 * time.Second, Control: bindTo(nic.InterfaceIndex)}
	for _, addr := range servers {
		addr = addr.Unmap()
		if !addr.Is4() || !addr.IsGlobalUnicast() || netip.MustParsePrefix("198.18.0.0/15").Contains(addr) {
			continue
		}
		conn, e := d.DialContext(ctx, proto+"4", net.JoinHostPort(addr.String(), "53"))
		if e == nil {
			return conn, nil
		}
	}
	return nil, errors.New("Нет доступного DNS физической сети")
}
func resolveWindows(ctx context.Context, family, host string) ([]netip.Addr, error) {
	if a, e := netip.ParseAddr(host); e == nil {
		return []netip.Addr{a}, nil
	}
	nic, e := physical(netip.IPv4Unspecified(), "auto")
	if e != nil {
		return nil, e
	}
	return lookupOn(ctx, nic, family, host)
}
func lookupOn(ctx context.Context, nic *ip.MibIfRow2, family, host string) ([]netip.Addr, error) {
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return physicalDNS(ctx, nic, strings.TrimRight(n, "46"))
	}}
	return resolver.LookupNetIP(ctx, family, host)
}
func localWindows(ctx context.Context, d device.Decision, private bool, kind string) (net.Conn, device.Decision, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	host, port, e := net.SplitHostPort(d.Target)
	if e != nil {
		return nil, d, e
	}
	target, err := netip.ParseAddr(host)
	if err != nil {
		target = netip.IPv4Unspecified()
		if strings.HasSuffix(d.Network, "6") {
			target = netip.IPv6Unspecified()
		}
	}
	nic, e := physical(target, kind)
	if e != nil {
		return nil, d, e
	}
	d.Interface = nic.Alias()
	addrs, e := lookupOn(ctx, nic, "ip"+d.Network[3:], host)
	if e != nil {
		return nil, d, e
	}
	local, e := net.InterfaceAddrs()
	if e != nil {
		return nil, d, e
	}
	self := map[netip.Addr]bool{}
	for _, a := range local {
		if p, e := netip.ParsePrefix(a.String()); e == nil {
			self[p.Addr().Unmap()] = true
		}
	}
	dial := net.Dialer{Control: bindTo(nic.InterfaceIndex)}
	last := errors.New("Адрес запрещён для прямого подключения")
	for _, a := range addrs {
		a = a.Unmap()
		if self[a] || a.Is6() != (d.Network[3] == '6') || device.Virtual6.Contains(a) || !(device.ExternalIPv4(a) || device.Public6(a) || private && a.IsPrivate()) {
			continue
		}
		conn, e := dial.DialContext(ctx, d.Network, net.JoinHostPort(a.String(), port))
		if e != nil {
			last = e
			continue
		}
		d.Remote = conn.RemoteAddr().String()
		return conn, d, nil
	}
	return nil, d, last
}

func init() {
	serverLookup = resolveWindows
	prepareClient = configureWindows
	startAdapter = func(ctx context.Context, scope string, v6 bool) (io.ReadWriteCloser, error) {
		return launchTunnel(ctx, scope, v6)
	}
	tcpIdentity = tunnelOwner(false)
	udpIdentity = tunnelOwner(true)
	otherDNS = forwardDNS
}
func forwardDNS(q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	nic, e := physical(netip.IPv4Unspecified(), "auto")
	if e != nil {
		return nil, e
	}
	c, e := physicalDNS(ctx, nic, "udp")
	if e != nil {
		return nil, e
	}
	defer c.Close()
	until, _ := ctx.Deadline()
	c.SetDeadline(until)
	if _, e = c.Write(q); e != nil {
		return nil, e
	}
	buf := make([]byte, 4096)
	n, e := c.Read(buf)
	if e != nil {
		return nil, e
	}
	var r dnsmessage.Message
	if n < 12 || binary.BigEndian.Uint16(buf) != binary.BigEndian.Uint16(q) || r.Unpack(buf[:n]) != nil || !r.Response {
		return nil, errors.New("ошибка DNS")
	}
	return buf[:n], nil
}
