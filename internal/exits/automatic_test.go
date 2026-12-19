package exits

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEndpointOwnership(t *testing.T) {
	const unit = "sample.service"
	const socket = "tcp ESTAB 0 0 10.1.0.1%lan:43112 8.8.8.8:1443 ino:23 cgroup:/system.slice/sample.service"
	const wildcard = "udp UNCONN 0 0 0.0.0.0:50444 0.0.0.0:* ino:901 cgroup:/system.slice/sample.service"
	lookup := func(port int, ino string) endpoint {
		if port != 50444 || ino != "901" {
			t.Fatal(port, ino)
		}
		return endpoint{"9.9.9.9", 33001, "udp"}
	}
	for raw, want := range map[string]endpoint{
		socket:   {"8.8.8.8", 1443, "tcp"},
		wildcard: {"9.9.9.9", 33001, "udp"},
		strings.Replace(socket, "8.8.8.8", "1.1.1.1", 1): {"1.1.1.1", 1443, "tcp"},
		strings.Replace(socket, "tcp", "udp", 1):         {"8.8.8.8", 1443, "udp"},
	} {
		p, seen := serviceEndpoint(raw, unit, lookup)
		if !seen || p != want {
			t.Fatal(raw, p)
		}
	}
	for _, raw := range []string{"", socket + "\n" + wildcard, strings.Replace(socket, unit, "x"+unit, 1),
		socket + "\n" + strings.Replace(socket, "1443", "1444", 1), wildcard + "\n" + wildcard, strings.Replace(wildcard, "ino:901", "", 1),
		strings.Replace(socket, "8.8.8.8", "192.168.1.1", 1), "tcp LISTEN 0 0 0.0.0.0:43112 0.0.0.0:*\n" + socket} {
		if p, _ := serviceEndpoint(raw, unit, lookup); p.valid() {
			t.Fatal(raw, p)
		}
	}
	const desktop = "0 0 192.168.1.3:36400 1.1.1.1:8443 users:((\"vpn\",pid=123,fd=99))"
	if desktopEndpoint(desktop, "123").Port != 8443 || desktopEndpoint(desktop, "12").valid() || desktopEndpoint(desktop+"\n"+strings.Replace(desktop, "8443", "443", 1), "123").valid() {
		t.Fatal("desktop peer ambiguity")
	}
}

func TestAutoPolicy(t *testing.T) {
	auto := SystemRoute{Kind: "gateway", Exit: "vpn", Auto: true}
	manual := SystemRoute{Kind: "gateway", Exit: "vpn", Protocol: "udp", Host: "8.8.8.8", Port: 3435}
	c := Config{Exits: map[string]Exit{"lan": {Type: "physical"}, "vpn": {Type: "vpn", Service: "run.service", Transport: "lan", AutoLink: "unit:run.service"}}, SystemRoutes: []SystemRoute{auto}}
	if err := c.ValidateSystemRoutes(); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []SystemRoute{{Kind: "dns", Exit: "vpn", Auto: true}, {Kind: "gateway", Exit: "vpn", Host: "1.1.1.1", Auto: true}, {Kind: "gateway", Exit: "lan", Auto: true}} {
		c.SystemRoutes = []SystemRoute{invalid}
		if c.ValidateSystemRoutes() == nil {
			t.Fatal(invalid)
		}
	}
	c.SystemRoutes = []SystemRoute{auto, manual}
	if c.ValidateSystemRoutes() == nil {
		t.Fatal("manual conflict")
	}
	manual.Disabled = true
	c.SystemRoutes = []SystemRoute{auto, manual}
	if err := c.ValidateSystemRoutes(); err != nil {
		t.Fatal(err)
	}
	target := SystemTarget{Kind: "gateway", Addresses: []string{"8.8.8.8"}, Protocol: "udp", Port: 3435}
	rows := []SystemTarget{target, target}
	suppressConflicts([]SystemRoute{auto, {}}, rows)
	if rows[0].Kind != "waiting" || rows[1].Kind != "gateway" {
		t.Fatal(rows)
	}
}

func TestIdleSocketRequiresCurrentPeer(t *testing.T) {
	var observed udpObservation
	if err := json.Unmarshal([]byte(`{"host":"1.1.1.1","port":443,"idle":true}`), &observed); err != nil {
		t.Fatal(err)
	}
	if observed.confirm("").valid() || observed.confirm("8.8.8.8").valid() || !observed.confirm("1.1.1.1").valid() {
		t.Fatal(observed)
	}
	observed.Idle = false
	if !observed.confirm("").valid() {
		t.Fatal("live observation rejected")
	}
}
