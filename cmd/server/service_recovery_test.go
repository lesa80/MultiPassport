package main

import (
	"context"
	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/vpn"
	"testing"
	"time"
)

func TestSecondLevelWindow(t *testing.T) {
	p := policyForTest
	now := time.Now()
	s := healthStatus{}
	fail := func() bool { return s.record(now, p, "failed", "timeout") }
	if fail() || fail() || !fail() || s.secondLevel() {
		t.Fatal("first attempt must be a menu action")
	}
	s.Attempts++
	tr := &trayMock{connected: true}
	ok := func() error { return nil }
	wait := func(_ time.Duration, f func() error) error { return f() }
	if err := restartMenu(tr, ok, ok, wait, func() { s.triedMenu = true }); err != nil || tr.actions != "downup" {
		t.Fatal(err)
	}
	s.RetryAt = now.Add(300 * time.Second).UnixMilli()
	if fail() || s.secondLevel() {
		t.Fatal("cooldown")
	}
	now = now.Add(301 * time.Second)
	if !fail() || !s.secondLevel() {
		t.Fatal("no escalation")
	}
	for _, result := range []string{"ok", "partial", "inactive"} {
		other := s
		other.record(now, p, result, "")
		for i := 0; i < 4; i++ {
			other.record(now, p, "failed", "")
		}
		if other.secondLevel() {
			t.Fatal("stale escalation", result)
		}
	}
	s.Attempts++
	if fail() || s.secondLevel() || s.State != "paused" {
		t.Fatal("retry loop")
	}
	tr.connected = false
	if restartMenu(tr, ok, ok, wait, func() { t.Fatal("idle client") }) == nil {
		t.Fatal("idle")
	}
}

func TestServiceScope(t *testing.T) {
	c := desktopFixture(t)
	id := "random-id"
	c.cfg.Health = map[string]exits.HealthPolicy{id: policyForTest}
	grant := desktopPolicy{Auto: true, Client: vpn.Desktop{Unit: "edge.service", Binary: "/opt/example", Launcher: "/opt/example"}}
	eligible := func(p desktopPolicy) bool { return serviceEligible(c.cfg, id, p, managedBinding{}) }
	if !eligible(grant) {
		t.Fatal("valid binding")
	}
	for _, mutate := range []func(*desktopPolicy){
		func(p *desktopPolicy) { p.Paused = true }, func(p *desktopPolicy) { p.Auto = false },
		func(p *desktopPolicy) { p.SkipService = true }, func(p *desktopPolicy) { p.Client.Unit = "another.service" },
	} {
		p := grant
		mutate(&p)
		if eligible(p) {
			t.Fatal("bad grant", p)
		}
	}
	if serviceEligible(c.cfg, id, grant, managedBinding{ID: id}) {
		t.Fatal("managed login")
	}
	if err := c.saveDesktop(id, grant); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"allowService", "checkService", "restartService"} {
		if _, err := c.managedCommand(context.Background(), id, action, c.cfg.Revision()); err == nil {
			t.Fatal("unauthorized action", action)
		}
	}
	c.cfg.Exits["other"] = c.cfg.Exits[id]
	if eligible(grant) {
		t.Fatal("duplicate")
	}
	delete(c.cfg.Exits, "other")
	c.cfg.Exits["base"] = exits.Exit{Type: "vpn"}
	if eligible(grant) {
		t.Fatal("nonphysical")
	}
}
