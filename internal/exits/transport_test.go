package exits

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
)

func TestTransportConfig(t *testing.T) {
	const cfg = `{"timeoutSeconds":3,"exits":{
 "base":{"type":"physical","probe":"https://example.org/"},
 "one":{"type":"vpn","device":"tun1","service":"one.service","probe":"https://example.org/","transport":"base","wifiOnly":true},
 "two":{"type":"vpn","device":"tun2","service":"two.service","probe":"https://example.org/","transport":"one","peer":"192.0.2.1"}
 }}`
	c, err := Load(strings.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Chain("two")
	if err != nil || !slices.Equal(got, []string{"base", "one", "two"}) {
		t.Fatal(got, err)
	}
	for _, pair := range [][2]string{
		{`"transport":"base"`, `"transport":"two"`},
		{`"transport":"one"`, `"transport":"two"`},
		{`"transport":"one"`, `"transport":"missing"`},
		{`"transport":"one"`, `"transport":"one","wifiOnly":true`},
		{"192.0.2.1", "invalid"},
		{`"device":"tun1"`, `"httpProxy":"127.0.0.1:2080","device":"tun1"`},
	} {
		if _, err := Load(strings.NewReader(strings.Replace(cfg, pair[0], pair[1], 1))); err == nil {
			t.Fatal("accepted invalid transport", pair)
		}
	}
}

func TestTransportEvidence(t *testing.T) {
	links := []Link{{Device: "wifi0", Physical: true, WiFi: true, Addresses: []string{"192.168.1.10"}}}
	const ok = "tcp ESTAB 0 0 192.168.1.10%wifi0:4567 198.51.100.2:443 cgroup:/system.slice/vpn.service"
	udp := strings.Replace(ok, "tcp", "udp", 1)
	allowed := []string{"wifi0"}
	for _, out := range []string{ok, udp, ok + "\n" + udp} {
		if dev, err := serviceDevice(out, "vpn.service", allowed, links); err != nil || dev != "wifi0" {
			t.Fatal(dev, err)
		}
	}
	for _, out := range []string{
		strings.Replace(udp, "ESTAB", "UNCONN", 1),
		strings.Replace(udp, "198.51.100.2:443", "0.0.0.0:*", 1),
		strings.Replace(udp, "198.51.100.2", "127.0.0.1", 1),
		strings.Replace(udp, "vpn.service", "other.service", 1),
		strings.Replace(udp, "%wifi0", "", 1),
		strings.Replace(udp, "1.10", "1.15", 1),
		ok + "\n" + strings.Replace(udp, "wifi0", "tun3", 1),
	} {
		if _, err := serviceDevice(out, "vpn.service", allowed, links); err == nil {
			t.Fatal("accepted UDP evidence", out)
		}
	}
	for _, out := range []string{"", strings.Replace(ok, "%wifi0", "", 1), strings.Replace(ok, "1.10", "1.15", 1), strings.Replace(ok, "vpn.service", "other.service", 1), ok + "\n" + strings.Replace(ok, "wifi0", "tun3", 1)} {
		if _, err := serviceDevice(out, "vpn.service", allowed, links); err == nil {
			t.Fatal("accepted socket", out)
		}
	}
	if _, err := peerDevice([]byte(`[{"dev":"wifi0"}]`), []string{"tun1"}); err == nil {
		t.Fatal("direct path bypassed tunnel")
	}
	if _, err := peerDevice([]byte(`[{"dev":"tun8","table":"2022"}]`), []string{"tun8"}); err != nil {
		t.Fatal(err)
	}
	if _, err := (Exit{WiFiOnly: true}).checkUnderlay(context.Background(), []string{"eth0"}, []Link{{Device: "eth0", Physical: true}}, false, ""); err == nil {
		t.Fatal("wired accepted")
	}
}

func TestMissingTransportNeverDials(t *testing.T) {
	c := pilot(t)
	c.Exits["amnezia"] = Exit{Type: "vpn", Transport: "sota", Device: "amn0"}
	all := []Link{{Device: "wifi0", Physical: true}, {Device: "amn0"}}
	for _, via := range []string{"amnezia", "external"} {
		_, _, err := c.connect(context.Background(), via, "example.org:443", all, func(Exit, context.Context, string, string) (net.Conn, error) {
			t.Fatal("opened connection with missing parent")
			return nil, nil
		})
		if err == nil {
			t.Fatal("no transport error")
		}
	}
}
