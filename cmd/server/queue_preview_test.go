package main

import (
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
	"slices"
	"testing"
)

func TestQueueOrderAndExplicitRules(t *testing.T) {
	cfg := exits.Config{Groups: map[string][]string{"default": {"wifi"}, "office": {"corp"}, "vpn": {"tun"}}, Routing: &exits.Routing{DefaultGroups: []string{"default", "office"}}, Rules: []exits.Rule{
		{Match: "*.test.example", Via: "office", FallbackGroups: []string{"vpn", "default"}},
		{Match: "queue.example", Via: "auto"},
		{Match: "local.example", LocalInterface: "wifi"},
	}}
	for _, network := range []string{"tcp4", "tcp6", "udp4", "udp6"} {
		r := registration{ID: "Phone", Public: "default", DeviceQueue: []string{"vpn", "office"}, LocalGroups: true, Settings: &device.ClientSettings{Scope: "full", UDP: "all", IPv6: true}}
		g := gateway{profile: r.profile()}
		session := g.session(cfg)
		p := g.profile.effective(cfg)
		for _, host := range []string{"site.example:443", "queue.example:443"} {
			gr, ok := p.selectNetwork(host, "Browser", network)
			if !ok || gr.Via != "vpn" {
				t.Fatal(gr)
			}
			if _, _, err := g.applyQueue(&gr, cfg, session.RulesRevision+":0,1", session.RulesRevision+":1"); err != nil || gr.Via != "office" {
				t.Fatal(gr, err)
			}
			if _, code, _ := g.applyQueue(&gr, cfg, "", session.RulesRevision+":0,1"); code != 403 {
				t.Fatal("empty order", code)
			}
		}
		if _, ok := session.LocalRule("local.example:443", "Browser", network, nil); !ok {
			t.Fatal("local rule lost")
		}
		if matched, local := session.LocalRule("host.test.example:443", "Browser", network, []string{"office", "vpn"}); local || matched.Primary == "" || cfg.Groups[matched.Primary] != nil {
			t.Fatal("explicit flow depends on the queue or bypasses the proxy", matched)
		}
		target, ok := p.selectNetwork("host.test.example:443", "Browser", network)
		if !ok {
			t.Fatal(target)
		}
		if deps, _, err := g.applyQueue(&target, cfg, session.RulesRevision+":-", session.RulesRevision+":0,1"); err != nil || len(deps) != 0 || target.Via != "office" || !slices.Equal(target.FallbackGroups, []string{"vpn", "default"}) {
			t.Fatal(target, deps, err)
		}
	}
}
func TestDeviceQueueSave(t *testing.T) {
	c := registeredConsole(t)
	_, err := c.manageClient(clientChange{Action: "create", Label: "Phone", Public: true, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	original := c.clients.invites["Phone"]
	yes := true
	q := clientChange{Action: "queue", ID: "Phone", Serial: 1, AccessRevision: c.cfg.Revision(), LocalGroups: &yes}
	for _, bad := range [][]string{nil, {"missing"}, {"default", "default"}} {
		q.DeviceQueue = bad
		if _, err := c.manageClient(q); err == nil {
			t.Fatal("accepted invalid order", bad)
		}
	}
	q.DeviceQueue = []string{}
	if _, err := c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	if _, err := c.manageClient(q); err == nil {
		t.Fatal("stale serial accepted")
	}
	if _, err := c.previewQueue(queuePreview{ID: "Phone", Address: "other.example"}); err == nil {
		t.Fatal("empty queue inherited")
	}
	if result, err := c.previewQueue(queuePreview{ID: "Phone", Address: "example.org"}); err != nil || result.Source != "Явное правило" {
		t.Fatal(result, err)
	}
	q.LocalSections = &yes
	q.DeviceQueue = []string{"default"}
	q.Serial++
	if _, err := c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	if r, err := c.previewQueue(queuePreview{ID: "Phone", Address: "other.example"}); err != nil || r.Source != "Очередь устройства" {
		t.Fatal(r, err)
	}
	q.Serial++
	q.LocalSections = nil
	q.UseShared = true
	q.DeviceQueue = nil
	if _, err := c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	if r, err := c.previewQueue(queuePreview{ID: "Phone", Address: "other.example"}); err != nil || r.Source != "Общая очередь" {
		t.Fatal(r, err)
	}
	rec := c.clients.records["Phone"]
	if rec.Serial != 4 || !rec.Private || !rec.LocalGroups || !rec.LocalSections || rec.DeviceQueue != nil || original != c.clients.invites["Phone"] {
		t.Fatal("queue edit changed registration")
	}
}
