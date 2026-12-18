package exits

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestBoundNetworks(t *testing.T) {
	for _, network := range []string{"udp4", "udp6", "tcp6"} {
		ctx, cancel := context.WithTimeout(WithNetwork(context.Background(), network), time.Second*2)
		defer cancel()
		host := "[::1]:0"
		if network == "udp4" {
			host = "127.0.0.1:0"
		}
		var addr string
		if network == "tcp6" {
			l, err := net.Listen(network, host)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			addr = l.Addr().String()
		} else {
			l, err := net.ListenPacket(network, host)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			addr = l.LocalAddr().String()
		}
		conn, err := (Exit{}).dial(ctx, "lo", addr)
		if err != nil {
			t.Fatal(network, err)
		}
		conn.Close()
		restricted, err := RestrictTargets(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		if conn, err = (Exit{}).dial(restricted, "lo", addr); err == nil {
			conn.Close()
			t.Fatal("access to loopback")
		}
	}
}
func TestIPv6Restrictions(t *testing.T) {
	for _, private := range []bool{true, false} {
		f := addressFilter{private: private, local: map[netip.Addr]bool{netip.MustParseAddr("2606:4700::1"): true}}
		for raw, want := range map[string]bool{"2606:4700::1": false, "2606:4700::1111": true, "fd4d:5054:3200::111": false, "fd00:1::1": private, "fe80::1": false, "2002:808:808::1": false, "64:ff9b::7f00:1": false} {
			if f.allows(netip.MustParseAddr(raw)) != want {
				t.Fatal(raw, private)
			}
		}
	}
}
