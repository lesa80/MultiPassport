package main

import (
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
	"slices"
	"testing"
)

func TestInterfacePermissions(t *testing.T) {
	cfg := exits.Config{Groups: map[string][]string{"default": {"net"}, "vpn": {"tun"}, "office": {"work"}}, Rules: []exits.Rule{
		{Match: "wiki.example.org", Via: "office"},
		{Match: "shared.example.org", Via: "auto"},
		{Match: "denied.example.org", Via: "default"},
		{Match: "fallback.example.org", Via: "default", FallbackGroups: []string{"office", "vpn"}},
	}}
	policy := &interfaceAccess{Queue: []string{"vpn"}, RulesOnly: []string{"office"}}
	for _, local := range []bool{false, true} {
		g := gateway{profile: registration{ID: "Client", Public: "default", LocalGroups: local, Settings: &device.ClientSettings{Scope: "full", UDP: "all", IPv6: true}, InterfaceAccess: policy}.profile()}
		s := g.session(cfg)
		if local {
			if !slices.Equal(s.DefaultQueue, policy.Queue) || len(s.Groups) != 1 || s.Groups[0].ID != "vpn" {
				t.Fatal(s)
			}
			if _, err := s.ClientQueue(s.RulesRevision + ":1"); err == nil {
				t.Fatal("rule-only promoted")
			}
		}
		for _, network := range []string{"tcp4", "udp4", "tcp6", "udp6"} {
			for host, want := range map[string]string{"wiki": "office", "outside": "vpn", "shared": "vpn", "denied": "", "fallback": "office"} {
				r, ok := g.profile.effective(cfg).selectNetwork(host+".example.org:443", "App", network)
				if ok != (want != "") || r.Via != want {
					t.Fatal(network, host, r, ok)
				}
				if !ok {
					continue
				}
				if _, _, err := g.applyQueue(&r, cfg, "", ""); err != nil || r.Via != want {
					t.Fatal(r, err)
				}
				if host == "fallback" && !slices.Equal(r.FallbackGroups, []string{"vpn"}) {
					t.Fatal(r)
				}
			}
		}
	}
}
func TestInterfaceAccessEdit(t *testing.T) {
	c := registeredConsole(t)
	q := clientChange{Action: "create", Label: "Tablet", InterfaceAccess: &interfaceAccess{Queue: []string{"default"}}}
	if _, err := c.manageClient(q); err == nil {
		t.Fatal("stale schema")
	}
	q.AccessRevision = c.cfg.Revision()
	if _, err := c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	q.ID, q.Action, q.Serial = "Tablet", "edit", 1
	q.InterfaceAccess = nil
	if _, err := c.manageClient(q); err != nil || c.clients.records[q.ID].InterfaceAccess == nil {
		t.Fatal("legacy edit", err)
	}
	q.Serial++
	q.InterfaceAccess = &interfaceAccess{Queue: []string{"default"}, RulesOnly: []string{"default"}}
	if _, err := c.manageClient(q); err == nil {
		t.Fatal("duplicate")
	}
	q.InterfaceAccess = &interfaceAccess{Queue: []string{"unknown"}}
	if _, err := c.manageClient(q); err == nil {
		t.Fatal("unknown")
	}
	q.InterfaceAccess = nil
	q.InheritAccess = true
	if _, err := c.manageClient(q); err != nil || c.clients.records[q.ID].InterfaceAccess != nil {
		t.Fatal(err)
	}
}

func TestQueueSectionsKeepExplicitRoutes(t *testing.T) {
	cfg := exits.Config{
		Groups:  map[string][]string{"default": {"net"}, "work": {"office"}, "vpn": {"internet"}},
		Routing: &exits.Routing{DefaultGroups: []string{"default"}, QueueOff: map[string]int{"vpn": 2}},
		Rules:   []exits.Rule{{Match: "example.org", Via: "vpn", FallbackGroups: []string{"work"}}},
	}
	g := gateway{profile: registration{ID: "Phone", Public: "default", LocalGroups: true}.profile()}
	s := g.session(cfg)
	if len(s.Groups) != 1 || len(s.Outside) != 2 || s.Outside[0].ID != "vpn" || !s.Outside[0].Disabled || s.Outside[1].Disabled {
		t.Fatal(s)
	}
	if _, err := s.ClientQueue(s.RulesRevision + ":1"); err == nil {
		t.Fatal("outside group promoted")
	}
	target := grant{Via: "vpn", FallbackGroups: []string{"work"}}
	g.profile.restrict(&target)
	if target.Via != "vpn" || !slices.Equal(target.FallbackGroups, []string{"work"}) {
		t.Fatal(target)
	}
	g.profile.queue = []string{"vpn"}
	g.profile.queueOff = map[string]int{"default": 1}
	own := g.session(cfg)
	if !slices.Equal(own.DefaultQueue, []string{"vpn"}) || own.Outside[0].ID != "default" || !own.Outside[0].Disabled {
		t.Fatal(own)
	}
	if cfg.ValidateQueueOff(map[string]int{"vpn": 1}, g.profile.queue) == nil {
		t.Fatal("active and disabled")
	}
	if cfg.ValidateQueueOff(map[string]int{"missing": 0}, nil) == nil {
		t.Fatal("unknown disabled")
	}
}

func TestDelegatedSectionsDoNotChangeExplicitRoutes(t *testing.T) {
	cfg := exits.Config{
		Groups:  map[string][]string{"home": {"lan"}, "office": {"work"}, "vpn": {"tun"}},
		Routing: &exits.Routing{DefaultGroups: []string{"home", "vpn"}},
		Rules:   []exits.Rule{{Match: "wiki.example.org", Via: "office", FallbackGroups: []string{"home"}}, {Match: "auto.example.org", Via: "auto"}},
	}
	for _, own := range [][]string{nil, {"home", "vpn"}} {
		r := registration{ID: "Tablet", Public: "home", DeviceQueue: own, LocalGroups: true, Settings: &device.ClientSettings{Scope: "full", UDP: "all", IPv6: true}}
		g := gateway{profile: r.profile()}
		before := g.session(cfg)
		r.LocalSections = true
		g.profile = r.profile()
		s := g.session(cfg)
		if !slices.Equal(before.DefaultQueue, s.DefaultQueue) || !slices.Equal(s.QueueGroups, []string{"home", "vpn", "office"}) || len(s.Outside) != 0 || len(s.Groups) != 3 || s.Groups[1].ID != "office" || s.Revision != before.Revision || s.RulesRevision == before.RulesRevision {
			t.Fatal(s)
		}
		if _, err := s.ClientQueue(before.RulesRevision + ":1"); err == nil {
			t.Fatal("stale header accepted")
		}
		for _, network := range []string{"tcp4", "tcp6", "udp4", "udp6"} {
			for _, step := range []struct{ order, off, via string }{
				{"", "", "home"}, {"1,0,2", "", "office"}, {"1,0,2", "1", "home"}, {"1,0,2", "", "office"}, {"0,2", "1", "home"}, {"-", "", ""}, {"", "", "home"},
			} {
				header := func(ids string) string {
					if ids == "" {
						return ""
					}
					return s.RulesRevision + ":" + ids
				}
				for _, name := range []string{"example.net", "auto.example.org", "wiki.example.org"} {
					target, ok := g.profile.effective(cfg).selectNetwork(name+":443", "Browser", network)
					if !ok {
						t.Fatal(name, network)
					}
					_, code, err := g.applyQueue(&target, cfg, header(step.order), header(step.off))
					if name == "wiki.example.org" {
						if err != nil || target.Via != "office" || !slices.Equal(target.FallbackGroups, []string{"home"}) {
							t.Fatal("explicit route changed", network, step, target, err)
						}
					} else if step.via == "" {
						if code != 403 {
							t.Fatal("empty override should close queue", code)
						}
					} else if err != nil || target.Via != step.via {
						t.Fatal(network, name, step, target, err)
					}
				}
			}
		}
		for _, block := range []func(*registration){
			func(d *registration) { d.LocalGroups = false },
			func(d *registration) { d.LocalSections = false },
			func(d *registration) { d.RulesOnly = []string{"office"} },
			func(d *registration) {
				d.InterfaceAccess = &interfaceAccess{Queue: []string{"home", "vpn"}, RulesOnly: []string{"office"}}
			},
			func(d *registration) { d.InterfaceAccess = &interfaceAccess{Queue: []string{"home", "vpn"}} },
			func(d *registration) { d.DeviceQueue = []string{} },
			func(d *registration) {
				d.DeviceQueue = []string{"home", "vpn"}
				d.QueueOff = map[string]int{"office": 0}
			},
		} {
			d := r
			block(&d)
			g.profile = d.profile()
			locked := g.session(cfg)
			if slices.Contains(locked.QueueGroups, "office") || slices.ContainsFunc(locked.Groups, func(g device.Group) bool { return g.ID == "office" }) {
				t.Fatal("forbidden group", locked)
			}
			if _, err := locked.ClientQueue(s.RulesRevision + ":1"); err == nil {
				t.Fatal("old permissions still valid")
			}
		}
	}
}
