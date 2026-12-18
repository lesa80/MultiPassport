package main

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/macclient/capture/packet"
)

func TestDualStack(t *testing.T) {
	m := packet.NewNames(device.Session{Settings: &device.ClientSettings{IPv6: true}}, true)
	h := packet.Handler{Names: m}
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("chat.example.org."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}}}
	raw, _ := q.Pack()
	reply, err := h.Answer(raw)
	if err != nil {
		t.Fatal(err)
	}
	var answer dnsmessage.Message
	if err = answer.Unpack(reply); err != nil || len(answer.Answers) != 1 {
		t.Fatal(err)
	}
	ip := netip.AddrFrom16(answer.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA)
	if !device.Virtual6.Contains(ip) {
		t.Fatal(ip)
	}
	if name, ok := m.Destination(net.JoinHostPort(ip.String(), "443")); !ok || name != "chat.example.org:443" {
		t.Fatal(name)
	}
	for target, want := range map[string]bool{"[fd4d:5054:3200::2]:53": false, "[fd00::1]:443": false, "[2606:4700::1111]:443": true, "[::ffff:8.8.8.8]:443": false} {
		if _, ok := m.Destination(target); ok != want {
			t.Fatal(target)
		}
	}
}
