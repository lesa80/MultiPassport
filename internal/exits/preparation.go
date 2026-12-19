package exits

import (
	"fmt"
	"slices"
	"time"
)

// Local to a running server. Never serialize observed endpoints into profiles.
// A renewal of an idle route must not extend the age of its evidence.
const preparationAge = 10 * time.Minute

type GatewayMemory map[string]confirmedGateway

type confirmedGateway struct {
	peer                     endpoint
	link, service, transport string
	until                    time.Time
}

func gatewayLink(l Link) string {
	return fmt.Sprintf("%d/%s/%s/%v", l.Index, l.Device, l.Gateway, l.Addresses)
}

func (g confirmedGateway) usable(e Exit, all []Link, now time.Time) bool {
	if !now.Before(g.until) || !g.peer.valid() || e.Service != g.service || e.Transport != g.transport || e.AutoLink != "unit:"+g.service {
		return false
	}
	return !slices.ContainsFunc(all, func(l Link) bool { return slices.Contains(l.Addresses, g.peer.Host) })
}

// Called only for a successful helper apply outside a trial. The server
// passes only slots whose installed device and selectors match the request.
func (c Config) ConfirmGateways(previous GatewayMemory, applied []SystemTarget, states []State, now time.Time) GatewayMemory {
	next := GatewayMemory{}
	active := c.ActiveRoutes()
	if len(active) != len(applied) {
		return next
	}
	for i, r := range active {
		t := applied[i]
		if !r.Auto || r.Kind != "gateway" || t.Kind != "gateway" || !t.Physical || t.LinkKey == "" || len(t.Addresses) != 1 {
			continue
		}
		e := c.Exits[r.Exit]
		if e.Service == "" || e.AutoLink != "unit:"+e.Service || c.Exits[e.Transport].Type != "physical" {
			continue
		}
		p := endpoint{t.Addresses[0], t.Port, t.Protocol}
		if !p.valid() {
			continue
		}
		if t.Prepared {
			old := previous[r.Exit]
			if old.peer == p && old.link == t.LinkKey && old.usable(e, nil, now) {
				next[r.Exit] = old
			}
			continue
		}
		for _, s := range states {
			if s.ID == r.Exit && s.Error == "" && len(s.Devices) > 0 && s.ParentDevice == t.Device {
				next[r.Exit] = confirmedGateway{p, t.LinkKey, e.Service, e.Transport, now.Add(preparationAge)}
				break
			}
		}
	}
	return next
}

func (g confirmedGateway) prepare(e Exit, all []Link, device string, now time.Time) SystemTarget {
	if g.usable(e, all, now) {
		for _, l := range all {
			if l.Physical && l.Device == device && gatewayLink(l) == g.link && (!e.WiFiOnly || l.WiFi) {
				return SystemTarget{Kind: "gateway", Device: device, Physical: true, LinkKey: g.link, Protocol: g.peer.Protocol, Port: g.peer.Port, Addresses: []string{g.peer.Host}, Prepared: true}
			}
		}
	}
	return SystemTarget{Kind: "waiting"}
}
