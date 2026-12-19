package main

import (
	"bytes"
	"encoding/json"
	"multipassport.local/v2/internal/exits"
	"testing"
)

func TestServiceTransportModes(t *testing.T) {
	const site = "https://example.org"
	cfg := exits.Config{TimeoutSeconds: 4, Exits: map[string]exits.Exit{
		"base": {Type: "physical", Probe: site},
		"one":  {Type: "vpn", Probe: site, AutoLink: "unit:one.service"},
		"two":  {Type: "vpn", Probe: site, AutoLink: "unit:two.service"}},
		Groups:  map[string][]string{"default": {"p0"}, "first": {"p1"}, "second": {"p2"}},
		Routing: &exits.Routing{Connections: true, Names: map[string]string{"default": "Default", "first": "First", "second": "Second", "base": "Base", "wifi:base": "WiFi", "lan:base": "LAN", "one": "One", "two": "Two", "p0": "Zero", "p1": "Primary", "p2": "Backup"}, Chains: map[string][]string{"p0": {"base"}}}}
	for _, steps := range [][][]string{{{"one"}, {"two"}}, {{"base", "one"}, {"base", "one", "two"}}, {{"one"}, {"one", "two"}}, {{"base", "one"}, {"base", "two"}}, {{"one"}, {"two"}}} {
		cfg.Routing.Chains["p1"], cfg.Routing.Chains["p2"] = steps[0], steps[1]
		plan, err := cfg.Plan()
		if err != nil {
			t.Fatal(steps, err)
		}
		edits := map[string]transportEdit{}
		for id, p := range plan {
			edits[id] = transportEdit{Transport: p.ID, WiFiOnly: &p.WiFiOnly}
		}
		if err := editTransports(cfg, edits); err != nil {
			t.Fatal(steps, err)
		}
		b, _ := json.Marshal(cfg)
		if _, err := exits.Load(bytes.NewReader(b)); err != nil {
			t.Fatal(steps, err)
		}
		for i, id := range []string{"one", "two"} {
			s := steps[i]
			want := ""
			if len(s) > 1 {
				want = s[len(s)-2]
			}
			if cfg.Exits[id].Transport != want || cfg.Exits[id].AutoLink != "unit:"+id+".service" {
				t.Fatal("wrong mode", steps)
			}
		}
	}
	cfg.Routing.Chains["p1"] = []string{"base", "one"}
	cfg.Routing.Chains["p2"] = []string{"one", "two"}
	if _, err := cfg.Plan(); err == nil {
		t.Fatal("conflicting parents accepted")
	}
}

func TestAutomaticDefaults(t *testing.T) {
	ready := func() bool { return true }
	e := exits.Exit{Type: "vpn", AutoLink: "unit:example.service", Service: "example.service", Transport: "base"}
	old := exits.Config{Exits: map[string]exits.Exit{"base": {Type: "physical"}}}
	cfg := exits.Config{Exits: map[string]exits.Exit{"base": {Type: "physical"}, "vpn": e}}
	updateAutomaticRoutes(&cfg, old, func() bool { return false })
	if len(cfg.SystemRoutes) != 0 {
		t.Fatal("helper unavailable")
	}
	updateAutomaticRoutes(&cfg, old, ready)
	if len(cfg.SystemRoutes) != 1 || !cfg.SystemRoutes[0].Auto {
		t.Fatal(cfg.SystemRoutes)
	}
	cfg.SystemRoutes[0].Disabled = true
	updateAutomaticRoutes(&cfg, cfg, ready)
	if len(cfg.SystemRoutes) != 1 || !cfg.SystemRoutes[0].Disabled {
		t.Fatal("reenabled")
	}
	cfg.SystemRoutes = nil
	updateAutomaticRoutes(&cfg, cfg, ready)
	if len(cfg.SystemRoutes) != 0 {
		t.Fatal("adopted existing profile")
	}
	cfg.SystemRoutes = []exits.SystemRoute{{Kind: "gateway", Exit: "vpn", Host: "example.net", Protocol: "tcp", Port: 443}}
	updateAutomaticRoutes(&cfg, old, ready)
	if len(cfg.SystemRoutes) != 1 || cfg.SystemRoutes[0].Auto {
		t.Fatal("overwrote manual route")
	}
	cfg.SystemRoutes = []exits.SystemRoute{{Kind: "gateway", Exit: "vpn", Auto: true}}
	delete(cfg.Exits, "vpn")
	updateAutomaticRoutes(&cfg, old, ready)
	if len(cfg.SystemRoutes) != 0 {
		t.Fatal("stale lease")
	}
}

func TestSetupAutomatic(t *testing.T) {
	c, raw := freshConsole(t)
	q := setupRequest{Revision: c.cfg.Revision(), Interfaces: []setupInterface{{Name: "Example", AutoLink: "unit:example.service", Physical: true, Probe: "https://example.org", AutoGateway: true}}}
	links := []exitCandidate{{Kind: "auto", AutoLink: "unit:example.service", Device: "tun1", Physical: true}}
	cfg, err := setupProfile(raw, q, links)
	if err != nil || len(cfg.SystemRoutes) != 1 || !cfg.SystemRoutes[0].Auto || cfg.SystemRoutes[0].Host != "" {
		t.Fatal(err, cfg.SystemRoutes)
	}
	q.Interfaces[0].Gateway = &setupEndpoint{"1.1.1.1", "tcp", 443}
	if _, err := setupProfile(raw, q, links); err == nil {
		t.Fatal("both modes")
	}
}
