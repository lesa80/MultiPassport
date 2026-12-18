package device

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func TestServerNames(t *testing.T) {
	names, err := addresses("Proxy-Server.local\n192.168.0.10:18785", "18784")
	if err != nil || !slices.Equal(names, []string{"proxy-server.local:18784", "192.168.0.10:18785"}) {
		t.Fatal(names, err)
	}
	for _, bad := range []string{"", "127.0.0.1", "100.64.0.2", "198.18.0.3", "0.0.0.2", "240.1.1.1", "169.254.1.1", "https://a.b", "a.b:443", "a.b:65536", "a.b:01234", "a.b/path", "*.local", "1.2.3.999", "a.b\na.b\na.b\na.b\na.b"} {
		if _, err := addresses(bad, "18784"); err == nil {
			t.Fatal(bad)
		}
	}
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		ips := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("198.18.1.1"), netip.MustParseAddr("8.8.8.8")}
		if host == "proxy-server.local" {
			ips = append(ips, netip.MustParseAddr("192.168.0.10"))
		}
		return ips, nil
	}
	got, err := resolve(context.Background(), names[0], lookup)
	if err != nil || !slices.Equal(got, []string{"192.168.0.10:18784"}) {
		t.Fatal(got, err)
	}
	if _, err = resolve(context.Background(), "other.local:18784", lookup); err == nil {
		t.Fatal("unsafe DNS")
	}
}

func TestRemoteDiscovery(t *testing.T) {
	names, err := addresses("outside.example:9999\nserver.local\n10.1.2.3\n203.0.113.5:1234", "18784")
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		switch host {
		case "outside.example":
			return []netip.Addr{netip.MustParseAddr("198.18.2.1"), netip.MustParseAddr("203.0.113.42")}, nil
		case "server.local":
			return []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("203.0.113.77")}, nil
		}
		return []netip.Addr{netip.MustParseAddr(host)}, nil
	}
	got, errs := candidates(context.Background(), names, lookup)
	want := []string{"10.1.2.3:18784", "203.0.113.42:9999", "203.0.113.5:1234"}
	if len(errs) != 0 || !slices.Equal(got, want) {
		t.Fatalf("%v %v", got, errs)
	}
	if _, err = resolve(context.Background(), names[0], lookup); err == nil {
		t.Fatal("WAN enrollment allowed")
	}
}

func TestLocalSessionOnlyTriesSavedLANWithPhysicalBinding(t *testing.T) {
	dir := t.TempDir()
	const external = "203.0.113.1:9999"
	const local = "192.168.1.20:18784"
	save := func(name, value string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	save("endpoint", external)
	var attempts []string
	client := Client{Endpoint: external, Prepare: func(d *net.Dialer) {
		d.Control = func(_, addr string, _ syscall.RawConn) error {
			attempts = append(attempts, addr)
			return errors.New("unreachable")
		}
	}}
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(host)}, nil
	}
	if _, err := client.LocalSession(context.Background(), dir, "", lookup); err == nil || len(attempts) > 0 {
		t.Fatal(err, attempts)
	}
	save("servers", external+"\n"+local)
	if _, err := client.LocalSession(context.Background(), dir, "", lookup); err == nil || !slices.Equal(attempts, []string{local}) || client.Endpoint != external {
		t.Fatal(err, attempts, client.Endpoint)
	}
}
