package exits

import (
	"slices"
	"strings"
	"testing"
)

func TestObservedEvidence(t *testing.T) {
	const unit = "example.service"
	const raw = "udp UNCONN 0 0 0.0.0.0:52033 0.0.0.0:* uid:70 fwmark:0xab cgroup:/system.slice/example.service"
	if got := datagramRouteArgs(raw, unit); !slices.Equal(got, []string{"ipproto", "udp", "sport", "52033", "mark", "0xab", "uid", "70"}) {
		t.Fatal(got)
	}
	for _, bad := range []string{raw + "\n" + raw, strings.Replace(raw, unit, "other.service", 1), strings.Replace(raw, "52033", "0", 1), strings.Replace(raw, "0.0.0.0:", "10.0.0.1:", 1), raw + "\ntcp ESTAB 0 0 192.0.2.2:55001 203.0.113.3:443 cgroup:/system.slice/example.service"} {
		if datagramRouteArgs(bad, unit) != nil {
			t.Fatal(bad)
		}
	}
	if peerFromLog("Configuring peer (private) via 192.0.2.123\n") != "192.0.2.123" {
		t.Fatal("valid peer")
	}
	for _, bad := range []string{"bad", "via 192.0.2.2", "peer via 127.0.0.1", "peer via 192.0.2.2\npeer via 192.0.2.3"} {
		if peerFromLog(bad) != "" {
			t.Fatal("invalid peer")
		}
	}
	owner := TunnelOwner{Device: "tun7", Index: 11, Unit: unit}
	all := []Link{{Device: "tun7", Index: 11}}
	if observedOwner("tun7", all, []TunnelOwner{owner}) != unit {
		t.Fatal("owner missing")
	}
	all[0].Index++
	if observedOwner("tun7", all, []TunnelOwner{owner}) != "" {
		t.Fatal("stale owner")
	}
}

func TestPairedClient(t *testing.T) {
	streams := []string{"111", "333"}
	pair := "u_str ESTAB 0 0 /run/private 111 * 222\nu_str ESTAB 0 0 * 222 * 111 users:((\"app\",pid=482,fd=9))"
	if got := pairedClient(pair, streams); got != "482" {
		t.Fatal(got)
	}
	for _, raw := range []string{strings.Split(pair, "\n")[1], strings.Replace(pair, "* 222", "* 123", 1), pair + "\n" + strings.NewReplacer("111", "333", "222", "444", "482", "483").Replace(pair)} {
		if pairedClient(raw, streams) != "" {
			t.Fatal("ambiguous pair accepted")
		}
	}
}

func TestTransportPins(t *testing.T) {
	cfg := Config{SystemRoutes: []SystemRoute{
		{Kind: "gateway", Exit: "a", Disabled: true, Protocol: "udp", Host: "192.0.2.9", Port: 53},
		{Kind: "dns", Exit: "base"},
		{Kind: "gateway", Exit: "a", Protocol: "udp", Host: "192.0.2.9", Port: 12345},
		{Kind: "gateway", Exit: "b", Protocol: "tcp", Host: "vpn.example.org", Port: 443},
	}}
	udp := cfg.transportPins("a")
	pin, ok := udpPin(udp, "192.0.2.9")
	if !ok || !pin.matches("192.0.2.9", "udp", "12345", "51901") || pin.matches("192.0.2.9", "tcp", "12345", "51901") || pin.matches("192.0.2.9", "udp", "12345", "51900") {
		t.Fatal(udp)
	}
	if _, ok := udpPin(append(udp, pin), "192.0.2.9"); ok {
		t.Fatal("ambiguous port")
	}
	if _, ok := udpPin(udp, "192.0.2.17"); ok {
		t.Fatal("wrong gateway")
	}
	p := cfg.transportPins("b")[0]
	if !p.matches("192.0.2.8", "tcp", "443", "51902") || p.matches("192.0.2.8", "tcp", "444", "51902") || p.matches("192.0.2.8", "tcp", "443", "2022") {
		t.Fatal(p)
	}
}
