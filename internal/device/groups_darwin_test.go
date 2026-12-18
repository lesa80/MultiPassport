package device

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPhysicalDNSSelection(t *testing.T) {
	raw := "resolver #1\n nameserver[0] : 198.18.0.2\n if_index : 5 (en0)\nresolver #2\n nameserver[0] : 192.168.1.1\n if_index : 13 (utun2)\nresolver #3\n nameserver[0] : 10.0.0.1\n nameserver[1] : 10.0.0.2\n if_index : 5 (en0)\n"
	servers := scopedServers(raw, "en0")
	if len(servers) != 2 || servers[0] != netip.MustParseAddr("10.0.0.1") {
		t.Fatal(servers)
	}
}

// Optional smoke test with the current Mac's physical interface. No route
// changes or server configuration required. It also checks the UDP dial path
// by resolving the host against the physical network's own resolver.
func TestPhysicalDeviceRoute(t *testing.T) {
	host := os.Getenv("MP_TEST_DEVICE_HOST")
	if host == "" {
		t.Skip("live check")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	nic, err := localInterface(ctx, "auto", "tcp4")
	if err != nil {
		t.Fatal(err)
	}
	kind := physicalKind(nic.Name)
	other := "ethernet"
	if kind == "ethernet" {
		other = "wifi"
	}
	if _, err := localInterface(ctx, other, "tcp4"); err != nil {
		s := Session{Targets: []Target{{Address: host + ":443", LocalInterface: other}}}
		conn, d, e := (Client{}).OpenSelected(ctx, s, "", host+":443", "Browser", "tcp4")
		if conn != nil || e == nil || d.Exit != "local" {
			t.Fatal("unexpected fallback", d, e)
		}
		t.Log("unavailable", other, e)
	}
	addrs, server, err := localLookup(ctx, nic, host, "ip4")
	if err != nil || len(addrs) == 0 {
		t.Fatal(err)
	}
	t.Log(kind, nic.Name, "scoped DNS", server, addrs)
	if addr, err := netip.ParseAddr(server); err == nil && addr.Is4() {
		target := net.JoinHostPort(server, "53")
		policy := Session{Settings: &ClientSettings{Scope: "full", UDP: "rules"}, AllowPrivate: true, Targets: []Target{{Address: target, LocalInterface: kind, Protocol: "udp"}}}
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, d, err := (Client{}).OpenSelected(ctx, policy, "", target, "Browser", "udp4")
			if d.Exit != "local" || d.Interface != nic.Name {
				t.Errorf("wrong UDP interface %v", d)
			}
			return conn, err
		}}
		if ips, err := resolver.LookupNetIP(ctx, "ip4", host+"."); err != nil || len(ips) == 0 {
			t.Fatal("UDP lookup", err)
		}
		t.Log("physical UDP response OK")
	}
	s := Session{Targets: []Target{{Address: host + ":443", LocalInterface: kind}}}
	flow, d, err := (&GroupFlows{}).Open(ctx, Client{}, s, host+":443", "Browser", "tcp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	if d.Exit != "local" || d.Interface != nic.Name || d.DNS == "" {
		t.Fatal(d)
	}
	if err := tls.Client(flow.Remote, &tls.Config{ServerName: host}).HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("verified TLS", d.Interface, d.Remote)
}

func TestLocalDNSAndDial(t *testing.T) {
	host := os.Getenv("MP_TEST_LOCAL_HOST")
	if host == "" {
		t.Skip("live check")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	s := Session{Revision: "test", AllowPrivate: true, Groups: []Group{{ID: "office"}}, Targets: []Target{{Address: host + ":443", Primary: "office"}}}
	data, _ := json.Marshal(map[string][]string{"test": {"office"}})
	if err := os.WriteFile(filepath.Join(dir, "group-switches.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	conn, d, err := (Client{}).OpenSelected(ctx, s, dir, host+":443", "Browser", "tcp4")
	t.Log(d.Interface, d.DNS, d.Remote)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if d.Exit != "local" || d.DNS == "" {
		t.Fatal("not local")
	}
	if err := tls.Client(conn, &tls.Config{ServerName: host}).HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
}
