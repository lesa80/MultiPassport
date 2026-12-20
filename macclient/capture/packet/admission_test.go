package packet

import (
	"io"
	"multipassport.local/v2/internal/device"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Exercise the actual handler paths with all ordinary TCP slots occupied.
type admissionConn struct {
	net.Conn
	dst string
}

func (c admissionConn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.dst))
}

func TestDedicatedControlSlots(t *testing.T) {
	h := &Handler{Peer: netip.MustParseAddr("198.18.0.2"), Names: NewNames(device.Session{}, true), Slots: make(chan struct{}, 1), ProbeSlots: make(chan struct{}, 1), DNSStreamSlots: make(chan struct{}, 1)}
	h.Slots <- struct{}{}
	for _, test := range []struct {
		dst  string
		data string
	}{
		{ProbeEndpoint, "invalid but exactly 32 bytes...."},
		{"198.18.0.2:53", "\x00\x01?"},
	} {
		client, server := net.Pipe()
		client.SetDeadline(time.Now().Add(time.Second * 2))
		go h.accept(admissionConn{server, test.dst})
		if _, err := io.WriteString(client, test.data); err != nil {
			t.Fatalf("%s: %v", test.dst, err)
		}
		client.Close()
	}
}

func TestDeniedTrafficStopsBeforeDial(t *testing.T) {
	owner := func(string, string) device.Process { return device.Process{Name: "test.exe"} }
	var tcp, udp int
	h := &Handler{Peer: netip.MustParseAddr("198.18.0.2"), Names: NewNames(device.Session{}, true), Slots: make(chan struct{}, 1), UDPSlots: make(chan struct{}, 1), UDP: "all",
		Owner: owner, UDPOwner: owner, Admit: func(name string, datagram bool) func() {
			if name != "test.exe" {
				t.Fatal("missing owner")
			}
			if datagram {
				udp++
			} else {
				tcp++
			}
			return nil
		}}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn := admissionConn{server, "192.0.2.8:8443"}
	h.Slots <- struct{}{}
	h.acceptUDP(conn)
	<-h.Slots
	h.accept(conn)
	if tcp != 1 || udp != 1 || len(h.Slots) != 0 || len(h.UDPSlots) != 0 {
		t.Fatal("admission counts or leaked slot", tcp, udp)
	}
}
