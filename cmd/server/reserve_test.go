package main

import (
	"bytes"
	"context"
	"errors"
	"multipassport.local/v2/internal/exits"
	"os"
	"slices"
	"testing"
)

func reserveFixture(t *testing.T) (*console, *testPeer, exits.Pair) {
	c, ch := transportFixture(t)
	cfg := c.cfg.Migrate(nil)
	cfg.Routing.Failover = "external"
	for _, steps := range cfg.Routing.Chains {
		if steps[0] == "wifi:direct" {
			steps[0] = "direct"
		}
	}
	cfg.Routing.Names["first"] = "First"
	cfg.Routing.Chains["first"] = []string{"direct", "amnezia"}
	cfg.Groups["external"] = slices.Insert(cfg.Groups["external"], 0, "first")
	ch.Groups = cfg.Groups
	ch.Routing = cfg.Routing
	ch.Health = map[string]exits.HealthPolicy{"amnezia": policyForTest}
	peer := &testPeer{parent: "sota"}
	c.peerID = "amnezia"
	c.route = peer
	report, err := c.preview(context.Background(), ch)
	if err != nil {
		t.Fatal(err)
	}
	ch.Reviewed = report.Revision
	ch.Apply = true
	if _, err = c.change(ch); err != nil {
		t.Fatal(err)
	}
	p, err := c.cfg.Pair()
	if err != nil {
		t.Fatal(err)
	}
	return c, peer, p
}
func TestTransportFailover(t *testing.T) {
	c, peer, p := reserveFixture(t)
	initial := c.config()
	next := p.Alternate(initial)
	ok := func() error { return nil }
	if err := c.transition(initial, next, ok); err != nil {
		t.Fatal(err)
	}
	if peer.parent != "direct" || c.trial != nil {
		t.Fatal(peer)
	}
	failed := func() error {
		if c.trial == nil || peer.parent != "sota" || c.config().Revision() != next.Revision() {
			t.Fatal("bad trial")
		}
		return errors.New("DNS timeout")
	}
	if c.transition(next, initial, failed) == nil || peer.parent != "direct" || c.trial != nil {
		t.Fatal("no rollback")
	}
	if err := c.transition(next, initial, ok); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(c.path)
	restored, err := exits.Load(bytes.NewReader(b))
	if err != nil || restored.Revision() != initial.Revision() || peer.parent != "sota" {
		t.Fatal(err, peer)
	}
	peer.reject = true
	if c.transition(initial, next, ok) == nil || peer.parent != "sota" {
		t.Fatal(peer)
	}
	peer.reject = false
	if err = os.WriteFile(c.path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if c.transition(initial, next, ok) == nil || peer.parent != "sota" {
		t.Fatal("concurrent edit")
	}
}
func TestManualReturn(t *testing.T) {
	c, _, p := reserveFixture(t)
	c.health.states = map[string]healthStatus{p.ID: {revision: c.cfg.Revision()}}
	if _, err := c.manage(context.Background(), p.ID, "return", false, c.cfg.Revision()); err != nil || c.health.states[p.ID].manual {
		t.Fatal(err)
	}
	if _, err := c.manage(context.Background(), p.ID, "return", true, c.cfg.Revision()); err != nil || !c.health.states[p.ID].manual {
		t.Fatal(err)
	}
	if _, err := c.requestReturn(c.cfg, p.ID, true); err == nil {
		t.Fatal("duplicate")
	}
	if _, err := c.requestReturn(p.Alternate(c.cfg), p.ID, true); err == nil {
		t.Fatal("already primary")
	}
}
