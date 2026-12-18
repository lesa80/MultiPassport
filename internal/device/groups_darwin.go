package device

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Ignore supplemental resolvers installed by the TUN. Read the physical
// interface's scoped servers, including static DNS configured in macOS.
func scopedServers(text, nic string) []netip.Addr {
	var ips []netip.Addr
	for _, block := range strings.Split(text, "resolver #") {
		if !strings.Contains(block, "("+nic+")") || strings.Contains(block, "Supplemental") {
			continue
		}
		for _, line := range strings.Split(block, "\n") {
			fields := strings.Fields(line)
			if len(fields) != 3 || !strings.HasPrefix(fields[0], "nameserver[") {
				continue
			}
			ip, err := netip.ParseAddr(fields[2])
			if err == nil && (ip.IsPrivate() && !Virtual6.Contains(ip) || ExternalIPv4(ip) || Public6(ip)) && !slices.Contains(ips, ip) {
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

func physicalDialer(nic *net.Interface) net.Dialer {
	return net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, raw syscall.RawConn) error {
		if !strings.HasSuffix(network, "6") {
			return bindIndex(nic.Index)(network, address, raw)
		}
		var result error
		if err := raw.Control(func(fd uintptr) {
			result = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, nic.Index)
		}); err != nil {
			return err
		}
		return result
	}}
}

// The first local dial may race the asynchronous installation of scoped
// routes. Retry only routing errors and never fall back to an unbound socket.
func dialPhysical(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		conn, err := d.DialContext(ctx, network, address)
		if attempt >= 12 || !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.EHOSTUNREACH) {
			return conn, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func localLookup(ctx context.Context, nic *net.Interface, host, family string) ([]netip.Addr, string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, "", nil
	}
	data, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		return nil, "", err
	}
	d := physicalDialer(nic)
	for _, ip := range scopedServers(string(data), nic.Name) {
		resolver := net.Resolver{PreferGo: true, Dial: func(c context.Context, network, _ string) (net.Conn, error) {
			return dialPhysical(c, &d, network, net.JoinHostPort(ip.String(), "53"))
		}}
		attempt, cancel := context.WithTimeout(ctx, 2400*time.Millisecond)
		addresses, e := resolver.LookupNetIP(attempt, family, host+".")
		cancel()
		if e == nil && len(addresses) > 0 {
			return addresses, ip.String(), nil
		}
	}
	return nil, "", fmt.Errorf("DNS интерфейса %s не вернул адрес %s", nic.Name, host)
}

func localInterface(ctx context.Context, kind, network string) (*net.Interface, error) {
	preferred, err := PhysicalDefault(ctx)
	if kind == "" {
		return preferred, err
	}
	if kind == "auto" {
		if err != nil {
			return nil, err
		}
		if physicalKind(preferred.Name) == "" {
			return nil, errors.New("нет доступного Wi-Fi или Ethernet")
		}
		return preferred, nil
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	if preferred != nil {
		interfaces = append([]net.Interface{*preferred}, interfaces...)
	}
	for _, nic := range interfaces {
		if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagRunning == 0 || physicalKind(nic.Name) != kind {
			continue
		}
		args := []string{"-n", "get"}
		if network[3] == '6' {
			args = append(args, "-inet6")
		}
		out, e := exec.CommandContext(ctx, "/sbin/route", append(args, "-ifscope", nic.Name, "default")...).Output()
		if e == nil && strings.Contains(string(out), "interface: "+nic.Name+"\n") && strings.Contains(string(out), "gateway:") {
			return &nic, nil
		}
	}
	return nil, fmt.Errorf("нет доступного интерфейса %s", map[string]string{"wifi": "Wi-Fi", "ethernet": "Ethernet"}[kind])
}

func dialLocal(ctx context.Context, d Decision, private bool, kind string) (net.Conn, Decision, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	nic, err := localInterface(ctx, kind, d.Network)
	if err != nil {
		return nil, d, err
	}
	d.Interface = nic.Name
	host, port, _ := net.SplitHostPort(d.Target)
	addresses, dns, err := localLookup(ctx, nic, host, "ip"+d.Network[3:])
	d.DNS = dns
	if err != nil {
		return nil, d, err
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return nil, d, err
	}
	self := map[netip.Addr]bool{}
	for _, a := range local {
		if p, e := netip.ParsePrefix(a.String()); e == nil {
			self[p.Addr().Unmap()] = true
		}
	}
	dialer := physicalDialer(nic)
	last := errors.New("недопустимый адрес для локального выхода")
	for _, ip := range addresses {
		ip = ip.Unmap()
		if self[ip] || ip.Is6() != (d.Network[3] == '6') || Virtual6.Contains(ip) || !(ExternalIPv4(ip) || Public6(ip) || private && ip.IsPrivate()) {
			continue
		}
		conn, err := dialPhysical(ctx, &dialer, d.Network, net.JoinHostPort(ip.String(), port))
		if err != nil {
			last = err
			continue
		}
		d.Remote = conn.RemoteAddr().String()
		return conn, d, nil
	}
	return nil, d, last
}
