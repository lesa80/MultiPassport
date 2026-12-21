// Package mobile is the small AAR boundary. Packets never cross the JVM bridge.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"multipassport.local/v2/internal/device"
)

// Platform operates on a snapshot of physical Android Networks for one attempt.
type Platform interface {
	Seal([]byte) ([]byte, error)
	Unseal([]byte) ([]byte, error)
	Bind(fd int, kind string) bool
	Lookup(host, kind string) string
	InterfaceName(kind string) string
	DnsServers(kind string) string
	IsSelf(ip string) bool
	Owner(protocol int, src, dst string) string
}

func InvitationAddresses(code string) (string, error) { return device.InvitationAddresses(code) }

func Pair(dir, code string, p Platform) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if p == nil {
		return errors.New("нет хранилища ключей")
	}
	return device.AddServer(ctx, dir, code, p)
}
func Catalog(root string) string {
	data, _ := json.Marshal(device.SavedServers(root))
	return string(data)
}
func SelectedDir(root string) string { return device.SelectedDir(root) }
func SelectServer(root, id string) error {
	return device.SelectServer(root, id)
}

func physical(p Platform, kind string) *net.Dialer {
	return &net.Dialer{Timeout: 6 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
		ok := false
		if e := raw.Control(func(fd uintptr) { ok = p.Bind(int(fd), kind) }); e != nil {
			return e
		}
		if !ok {
			return errors.New("нет доступа к физической сети")
		}
		return nil
	}}
}

func lookup(ctx context.Context, p Platform, host, kind string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	result := make(chan string, 1)
	go func() { result <- p.Lookup(host, kind) }()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case raw := <-result:
		var ips []netip.Addr
		for _, s := range strings.Fields(raw) {
			if ip, e := netip.ParseAddr(s); e == nil && ip.Zone() == "" {
				ips = append(ips, ip.Unmap())
			}
		}
		if len(ips) == 0 {
			return nil, errors.New("DNS физической сети не вернул адрес")
		}
		return ips, nil
	}
}

func direct(ctx context.Context, p Platform, d device.Decision, private bool, kind string) (net.Conn, device.Decision, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	d.Interface = p.InterfaceName(kind)
	if d.Interface == "" {
		return nil, d, errors.New("интерфейс недоступен")
	}
	host, port, _ := net.SplitHostPort(d.Target)
	ips, e := lookup(ctx, p, host, kind)
	if e != nil {
		return nil, d, e
	}
	last := errors.New("недопустимый адрес прямого подключения")
	for _, ip := range ips {
		if !ip.Is4() || !(device.ExternalIPv4(ip) || private && ip.IsPrivate()) || p.IsSelf(ip.String()) {
			continue
		}
		conn, err := physical(p, kind).DialContext(ctx, d.Network, net.JoinHostPort(ip.String(), port))
		if err != nil {
			last = err
			continue
		}
		d.Remote = conn.RemoteAddr().String()
		return conn, d, nil
	}
	return nil, d, last
}

func RemoveServer(root, id string) error {
	return device.RemoveServer(root, id)
}
