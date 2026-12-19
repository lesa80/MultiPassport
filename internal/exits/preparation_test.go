package exits

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestGatewayPreparation(t *testing.T) {
	now := time.Now()
	l := Link{Index: 3, Device: "en0", Physical: true, Gateway: "192.168.1.1", Addresses: []string{"192.168.1.8"}}
	e := Exit{Type: "vpn", Transport: "auto-physical", Service: "vpn.service", AutoLink: "unit:vpn.service"}
	cfg := Config{Exits: map[string]Exit{"v": e, "auto-physical": {Type: "physical"}}, SystemRoutes: []SystemRoute{{Kind: "gateway", Auto: true, Exit: "v"}}}
	s := []State{{ID: "v", Devices: []string{"tun3"}, ParentDevice: l.Device}}
	for _, proto := range []string{"tcp", "udp"} {
		live := SystemTarget{Kind: "gateway", LinkKey: gatewayLink(l), Physical: true, Device: l.Device, Protocol: proto, Port: 1234, Addresses: []string{"8.8.8.8"}}
		remember := func(states []State) GatewayMemory { return cfg.ConfirmGateways(nil, []SystemTarget{live}, states, now) }
		if len(remember(nil)) > 0 || len(remember([]State{{ID: "v", Devices: []string{"tun3"}, ParentDevice: "tun2"}})) > 0 {
			t.Fatal("unverified underlay")
		}
		m := remember(s)
		g := m["v"]
		prepared := g.prepare(e, []Link{l}, l.Device, now.Add(9*time.Minute))
		if !prepared.Prepared || prepared.Kind != "gateway" || prepared.Addresses[0] != "8.8.8.8" || prepared.Port != 1234 || prepared.Protocol != proto {
			t.Fatal(prepared)
		}
		next := cfg.ConfirmGateways(m, []SystemTarget{prepared}, nil, now.Add(9*time.Minute))
		if next["v"] != g || next["v"].prepare(e, []Link{l}, l.Device, now.Add(preparationAge)).Prepared {
			t.Fatal("idle renewal extended validity")
		}
		if len(cfg.ConfirmGateways(nil, []SystemTarget{prepared}, s, now)) != 0 {
			t.Fatal("prepared counted as live")
		}
		for _, bad := range []func(*Link){
			func(x *Link) { x.Index++ }, func(x *Link) { x.Gateway = "192.168.1.2" }, func(x *Link) { x.Addresses = []string{"192.168.1.99"} }, func(x *Link) { x.Physical = false },
		} {
			changed := l
			bad(&changed)
			if g.prepare(e, []Link{changed}, changed.Device, now).Prepared {
				t.Fatal(changed)
			}
		}
		other := e
		other.Service = "other.service"
		other.AutoLink = "unit:other.service"
		if g.prepare(other, []Link{l}, l.Device, now).Prepared || g.prepare(e, []Link{l, {Addresses: []string{"8.8.8.8"}}}, l.Device, now).Prepared {
			t.Fatal("wrong service or local peer")
		}
		rows := []SystemTarget{prepared, live}
		suppressConflicts([]SystemRoute{{Auto: true}, {Auto: true}}, rows)
		if rows[0].Kind != "waiting" || rows[1].Kind != "gateway" {
			t.Fatal("prepared must yield to live route")
		}
		live.Addresses = []string{"1.1.1.1"}
		if remember(s)["v"].peer.Host != "1.1.1.1" {
			t.Fatal("old host retained")
		}
		data, _ := json.Marshal(cfg)
		if strings.Contains(string(data), "8.8.8.8") {
			t.Fatal("gateway written into config")
		}
	}
}
