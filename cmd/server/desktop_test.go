package main

import (
	"context"
	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/vpn"
	"os"
	"path/filepath"
	"testing"
)

func desktopFixture(t *testing.T) *console {
	e := exits.Exit{Type: "vpn", Service: "edge.service", AutoLink: "unit:edge.service", Transport: "base"}
	return &console{path: filepath.Join(t.TempDir(), "exits.json"), cfg: exits.Config{Exits: map[string]exits.Exit{"base": {Type: "physical"}, "random-id": e}}}
}
func TestDesktopEligibility(t *testing.T) {
	c := desktopFixture(t)
	if !desktopEligible(c.cfg, "random-id", managedBinding{}) || desktopEligible(c.cfg, "base", managedBinding{}) || desktopEligible(c.cfg, "random-id", managedBinding{Unit: "edge.service"}) {
		t.Fatal("binding")
	}
	c.cfg.Exits["duplicate"] = c.cfg.Exits["random-id"]
	if desktopEligible(c.cfg, "random-id", managedBinding{}) {
		t.Fatal("ambiguous")
	}
	delete(c.cfg.Exits, "duplicate")
	for _, a := range []string{"poll", "stable", "exec", "restartApp", "/bin/bash"} {
		if _, err := c.managedCommand(context.Background(), "random-id", a, c.cfg.Revision()); err == nil {
			t.Fatal(a)
		}
	}
	if _, err := c.managedCommand(context.Background(), "random-id", "enable", "stale"); err == nil {
		t.Fatal("stale config")
	}
	if len(c.desktopSnapshot(c.cfg)) != 0 {
		t.Fatal("side effect")
	}
}
func TestDesktopPauseAndBudget(t *testing.T) {
	c := desktopFixture(t)
	p := desktopPolicy{Client: vpn.Desktop{Unit: "edge.service", Launcher: "/usr/bin/example", Binary: "/usr/lib/example"}, Auto: true, Next: 60}
	if p.due(59) || !p.due(60) {
		t.Fatal("cooldown")
	}
	p.Paused = true
	if err := c.saveDesktop("random-id", p); err != nil {
		t.Fatal(err)
	}
	restored, err := c.loadDesktop("random-id")
	if err != nil || restored != p || restored.due(100) {
		t.Fatal("manual pause not durable")
	}
	st, err := os.Stat(c.desktopPath("random-id"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	p.Paused = false
	p.Attempts = 2
	if p.due(500) {
		t.Fatal("attempt limit")
	}
	if other, _ := c.loadDesktop("different"); other.due(500) {
		t.Fatal("implicit grant")
	}
	if err = os.WriteFile(c.desktopPath("random-id"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = c.loadDesktop("random-id"); err == nil {
		t.Fatal("invalid config")
	}
}
func TestDesktopSnapshotRequiresExactUnit(t *testing.T) {
	c := desktopFixture(t)
	c.desktop.publish(managedStatus{ID: "random-id", Unit: "edge.service", Phase: "connected", Desktop: true})
	if len(c.desktopSnapshot(c.cfg)) != 1 {
		t.Fatal("missing")
	}
	e := c.cfg.Exits["random-id"]
	e.Service = "other.service"
	e.AutoLink = "unit:other.service"
	c.cfg.Exits["random-id"] = e
	if len(c.desktopSnapshot(c.cfg)) != 0 {
		t.Fatal("stale control")
	}
}

func TestDesktopGrantPauseAndNoUnexpectedRestart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	if err := os.Mkdir(filepath.Join(dir, "multipassport2"), 0700); err != nil {
		t.Fatal(err)
	}
	c := desktopFixture(t)
	menu := &trayMock{connected: true}
	app := vpn.Desktop{Unit: "edge.service", Launcher: "/usr/bin/example", Binary: "/usr/lib/example"}
	c.desktop.lookup = func(string) (vpn.Desktop, vpnMenu, error) { return app, menu, nil }
	rev := c.cfg.Revision()
	step := func(action string) *managedStatus {
		t.Helper()
		st, err := c.desktopStep(context.Background(), "random-id", action, rev)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := step("poll"); st.Auto || !st.Running || menu.actions != "" {
		t.Fatal("discovery changed state")
	}
	if _, err := os.Stat(c.desktopPath("random-id")); !os.IsNotExist(err) {
		t.Fatal("discovery persisted grant")
	}
	if st := step("enable"); !st.Auto || menu.actions != "" {
		t.Fatal("duplicate launch")
	}
	if st := step("disconnect"); !st.Paused || menu.actions != "down" {
		t.Fatal(st)
	}
	c.desktop.states = nil
	menu.connected = false
	if st := step("poll"); !st.Paused || st.Wanted || menu.actions != "down" {
		t.Fatal("resumed manual pause")
	}
	app.Binary = "/changed"
	if _, err := c.desktopStep(context.Background(), "random-id", "connect", rev); err == nil {
		t.Fatal("changed binary accepted")
	}
	if st := step("disable"); st.Auto || menu.actions != "down" {
		t.Fatal("failed to revoke")
	}
}
