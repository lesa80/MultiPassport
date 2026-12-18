package exits

import (
	"slices"
	"testing"
)

func pairProfile(t *testing.T) Config {
	c := exampleProfile(t).Migrate(nil)
	c.Routing.Failover = "external"
	e := c.Exits["sota"]
	e.WiFiOnly = false
	c.Exits["sota"] = e
	for _, steps := range c.Routing.Chains {
		if steps[0] == "wifi:direct" {
			steps[0] = "direct"
		}
	}
	c.Routing.Names["primary"] = "Physical to VPN"
	c.Routing.Chains["primary"] = []string{"direct", "amnezia"}
	c.Groups["external"] = slices.Insert(c.Groups["external"], 0, "primary")
	c.Health = map[string]HealthPolicy{"amnezia": {Interval: 30, Threshold: 3, Cooldown: 300, AutoReconnect: true, ConfirmURL: "https://second.example/"}}
	return c
}
func TestPairSelection(t *testing.T) {
	c := pairProfile(t)
	if _, err := reload(c); err != nil {
		t.Fatal(err)
	}
	p, err := c.Pair()
	if err != nil || p.Selected(c) != p.Reserve {
		t.Fatal(p, err)
	}
	next := p.Alternate(c)
	for _, cfg := range []Config{c, next} {
		for _, k := range []string{p.Primary, p.Reserve} {
			if cfg.chainActive(k, cfg.Exits[p.ID]) != (p.Selected(cfg) == k) {
				t.Fatal("incorrect attribution", k)
			}
		}
		if !cfg.chainActive(c.Groups["external"][2], cfg.Exits["sota"]) || !cfg.chainActive(p.ID, cfg.Exits[p.ID]) {
			t.Fatal("skipped independent route")
		}
	}
	if p.Selected(next) != p.Primary || p.Selected(c) != p.Reserve {
		t.Fatal("snapshot mutated")
	}
	if _, err = reload(next); err != nil {
		t.Fatal(err)
	}
	if p.Alternate(next).Revision() != c.Revision() {
		t.Fatal("not reversible")
	}
	for _, bad := range []func(Config){
		func(c Config) { c.Routing.Failover = "" },
		func(c Config) { c.Routing.Failover = "missing" },
		func(c Config) { c.Groups["default"] = []string{"primary"} },
		func(c Config) { c.Groups["external"] = c.Groups["external"][1:] },
		func(c Config) { delete(c.Health, "amnezia") },
		func(c Config) { c.Routing.Chains["primary"] = []string{"wifi:direct", "amnezia"} },
	} {
		c := pairProfile(t)
		bad(c)
		if _, err := reload(c); err == nil {
			t.Fatal("invalid failover accepted", c.Groups)
		}
	}
}
