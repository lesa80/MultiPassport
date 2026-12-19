package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/macclient/capture/packet"
)

func TestVirtualLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host := "example.org"
	profile := device.Session{Targets: []device.Target{{Address: host + ":443"}}}
	h := &packet.Handler{Peer: netip.MustParseAddr("198.18.0.2"), Slots: make(chan struct{}, 8), Owner: func(a, b string) device.Process { return device.Process{Name: "mpcapture-test"} }, Emit: func(v any) { t.Logf("%+v", v) }}
	left, right := pipe.New("", "", 1500)
	if os.Getenv("MP_LIVE") == "1" {
		dir, _ := os.UserHomeDir()
		c, err := device.Load(filepath.Join(dir, "Library", "Application Support", "MultiPassport2"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := c.Session(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !s.TUNEnabled() {
			t.Fatal("TUN disabled")
		}
		profile = s
		h.Client = c
	} else {
		profile.TUN = true
		profile.Device = "client"
		profile.Revision = "binding"
		h.Client = internalTestServer(t, profile)
	}
	h.Names = packet.NewNames(profile, false)
	receiver, err := core.CreateStack(&core.Config{LinkEndpoint: right, TransportHandler: h})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	defer sender.Close()
	if e := sender.CreateNIC(1, left); e != nil {
		t.Fatal(e)
	}
	src := tcpip.AddrFrom4([4]byte{198, 18, 0, 1})
	if e := sender.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: src.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	sender.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	dest := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(h.Peer.As4()), Port: 53}
	dns, err := gonet.DialUDP(sender, nil, &dest, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	dns.SetDeadline(time.Now().Add(2 * time.Second))
	ticket := h.BeginProbe()
	question := packet.ProbeName(ticket) + "."
	if os.Getenv("MP_LIVE") != "1" {
		for _, tc := range []struct {
			name string
			typ  dnsmessage.Type
			n    int
			code dnsmessage.RCode
		}{{host + ".", dnsmessage.TypeA, 1, 0}, {host + ".", dnsmessage.TypeAAAA, 0, 0}, {"test.local.", dnsmessage.TypeA, 0, dnsmessage.RCodeRefused}} {
			q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(tc.name), Type: tc.typ, Class: dnsmessage.ClassINET}}}
			b, _ := q.Pack()
			if _, err = dns.Write(b); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 1024)
			n, err := dns.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			var a dnsmessage.Message
			if a.Unpack(buf[:n]) != nil || len(a.Answers) != tc.n || a.RCode != tc.code {
				t.Fatalf("bad DNS response %+v", a)
			}
			if tc.n == 1 && a.Answers[0].Body.(*dnsmessage.AResource).A == h.Peer.As4() {
				t.Fatal("wrong address")
			}
		}
	}
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(question), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, _ := query.Pack()
	if _, err = dns.Write(data); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := dns.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var answer dnsmessage.Message
	if answer.Unpack(buf[:n]) != nil || len(answer.Answers) != 1 {
		t.Fatal("missing internal answer")
	}
	ip := answer.Answers[0].Body.(*dnsmessage.AResource).A
	if ip != [4]byte{198, 18, 0, 3} {
		t.Fatal("unexpected internal address")
	}
	dest.Addr = tcpip.AddrFrom4(ip)
	dest.Port = 443
	exchange := func(request string) bool {
		conn, err := gonet.DialContextTCP(ctx, sender, dest, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err = io.WriteString(conn, request); err != nil {
			return false
		}
		var reply [32]byte
		_, err = io.ReadFull(conn, reply[:])
		return err == nil && string(reply[:]) == ticket[32:]
	}
	if exchange(ticket[32:]) || !exchange(ticket[:32]) || exchange(ticket[:32]) {
		t.Fatal("challenge mismatch or replay")
	}
	if os.Getenv("MP_LIVE") != "1" || len(profile.Checks) == 0 || os.Getenv("MP_TEST_EXTERNAL") != "1" {
		return
	}
	host, _, err = net.SplitHostPort(profile.Checks[0])
	if err != nil {
		t.Fatal(err)
	}
	virt, _ := h.Names.Assign(host)
	dest.Addr = tcpip.AddrFrom4(virt.As4())
	dest.Port = 443
	conn, err := gonet.DialContextTCP(ctx, sender, dest, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	https := tls.Client(conn, &tls.Config{ServerName: host})
	if err = https.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(https, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	resp, err := http.ReadResponse(bufio.NewReader(https), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	t.Log(resp.Status)
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
}
