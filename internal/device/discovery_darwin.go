package device

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// The full TUN synthesizes DNS results. Re-resolve only configured server names
// on the physical network; never use a virtual address as the outer transport.
func networkLookup(ctx context.Context, network, name string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, network, name)
	for _, ip := range ips {
		if ip.IsPrivate() || ExternalIPv4(ip.Unmap()) {
			return ips, err
		}
	}
	if len(ips) == 0 || strings.HasSuffix(name, ".local") {
		return ips, err
	}
	nic, err := PhysicalDefault(ctx)
	if err != nil {
		return nil, err
	}
	data, err := exec.CommandContext(ctx, "/usr/sbin/ipconfig", "getoption", nic.Name, "domain_name_server").Output()
	if err != nil {
		return nil, errors.New("нет DNS физической сети для адреса сервера")
	}
	for _, value := range strings.FieldsFunc(string(data), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		addr, e := netip.ParseAddr(value)
		if e != nil || !addr.Is4() || !(addr.IsPrivate() || ExternalIPv4(addr)) {
			continue
		}
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Second, Control: bindIndex(nic.Index)}
			return d.DialContext(ctx, network, net.JoinHostPort(addr.String(), "53"))
		}}
		attempt, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		ips, err = resolver.LookupNetIP(attempt, "ip4", name+".")
		cancel()
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
	}
	return nil, errors.New("DNS физической сети не вернул адрес сервера")
}

func PhysicalDefault(ctx context.Context) (*net.Interface, error) {
	out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "interface:" && strings.HasPrefix(fields[1], "en") {
			nic, err := net.InterfaceByName(fields[1])
			if err == nil && nic.Flags&net.FlagUp != 0 {
				return nic, nil
			}
		}
	}
	return nil, errors.New("нет физического маршрута по умолчанию к внешнему серверу")
}

func bindIndex(index int) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var e error
		if err := raw.Control(func(fd uintptr) { e = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, index) }); err != nil {
			return err
		}
		return e
	}
}

func prepareRemote(ctx context.Context, c *Client) error {
	nic, err := PhysicalDefault(ctx)
	if err != nil {
		return err
	}
	c.Prepare = func(d *net.Dialer) { d.Control = bindIndex(nic.Index) }
	return nil
}
