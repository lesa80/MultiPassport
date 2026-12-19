package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"multipassport.local/v2/internal/exits"
)

func TestDiscoverVPN(t *testing.T) {
	const units = "ngatetun.service generated -\nsota-connect.service enabled enabled\nAmneziaVPN.service disabled -"
	const links = `[{"ifname":"lan","linkinfo":{"info_kind":"bridge"}},{"ifname":"tun1","linkinfo":{"info_kind":"tun"}},{"ifname":"tun2","linkinfo":{"info_kind":"tun"}},{"ifname":"wg-home","linkinfo":{"info_kind":"wireguard"}}]`
	const ips = `[{"ifname":"tun1","addr_info":[{"local":"172.19.0.1"}]}]`
	got := candidates(units, links, ips, "tun2:tun:connected:NGate VPN Tunnel (tun2)\ntun1:tun:connected:SOTA\n", "192.0.2.6")
	if len(got) != 4 || got[0].Device != "tun2" || got[1].Device != "" || got[1].Peer != "192.0.2.6" || got[2].Device != "tun1" || got[3].Device != "wg-home" {
		t.Fatal(got)
	}
	unknown := candidates(units, links, ips, "", "")
	if unknown[2].Address != "" || unknown[2].Device != "" {
		t.Fatal("An arbitrary tunnel must not be associated with SOTA")
	}
	if len(candidates(units, "", "", "", "")) != 3 || len(candidates("", "", "", "", "")) != 0 {
		t.Fatal("offline inventory")
	}
}

func freshOutlet(t *testing.T) *console {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	if err := os.Mkdir(filepath.Join(tmp, "multipassport2"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(tmp, "exits.json")
	raw := []byte(`{"timeoutSeconds":5,"groups":{"default":["direct"]},"exits":{"direct":{"type":"physical","probe":"https://example.org/"}}}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := exits.Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return &console{cfg: cfg, path: path, key: "test"}
}

func draftFor(t *testing.T, c *console) changes {
	t.Helper()
	f, err := os.Open(c.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := exits.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.Migrate(nil)
	return changes{Routing: cfg.Routing, Timeout: cfg.TimeoutSeconds, Groups: cfg.Groups, Revision: c.cfg.Revision(), ExitEdits: map[string]exitEdit{}, Probes: map[string]string{}}
}

func TestOutletDraft(t *testing.T) {
	c := freshOutlet(t)
	t.Setenv("PATH", filepath.Dir(c.path))
	if err := os.WriteFile(filepath.Join(filepath.Dir(c.path), "ip"), []byte("#!/bin/sh\necho '[]'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ch := draftFor(t, c)
	ch.ExitEdits = map[string]exitEdit{
		"ngate":     {Action: "add", Kind: "ngate"},
		"sota":      {Action: "add", Kind: "sota", Address: "172.19.0.1"},
		"amnezia":   {Action: "add", Kind: "amnezia", Device: "amn0", Peer: "192.0.2.1"},
		"vpn-other": {Action: "add", Kind: "manual", Device: "wg0"},
	}
	for id, e := range ch.ExitEdits {
		ch.Probes[id] = "https://example.org/"
		ch.Routing.Names[id] = id
		ch.Routing.Names["via-"+id] = id
		chain := []string{"direct", id}
		if e.Kind == "manual" {
			chain = chain[1:]
		}
		ch.Routing.Chains["via-"+id] = chain
	}
	report, err := c.preview(context.Background(), ch)
	if err != nil || len(report.Paths) != 4 || len(c.cfg.Exits) != 1 {
		t.Fatal(report, err)
	}
	ch.Apply = true
	if _, err = c.change(ch); err == nil {
		t.Fatal("without preview")
	}
	ch.Reviewed = report.Revision
	if _, err = c.change(ch); err != nil {
		t.Fatal(err)
	}
	if c.cfg.Exits["ngate"].NMConnection != exits.NGateConnection || !c.cfg.Exits["amnezia"].VerifyPeerLog || c.cfg.Exits["vpn-other"].Transport != "" {
		t.Fatal(c.cfg.Exits)
	}
	saved, err := os.ReadFile(c.path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded, err := exits.Load(bytes.NewReader(saved)); err != nil || reloaded.Revision() != report.Revision {
		t.Fatal(err)
	}
	ch = draftFor(t, c)
	ch.ExitEdits["vpn-other"] = exitEdit{Action: "update", Kind: "manual", Address: "10.1.1.8"}
	if cfg, err := c.configure(ch); err != nil || cfg.Exits["vpn-other"].Device != "" || cfg.Exits["vpn-other"].Address != "10.1.1.8" {
		t.Fatal(err)
	}
	ch.ExitEdits["vpn-other"] = exitEdit{Action: "remove"}
	if _, err = c.change(ch); err == nil {
		t.Fatal("dangling chain")
	}
	delete(ch.Routing.Names, "vpn-other")
	delete(ch.Routing.Names, "via-vpn-other")
	delete(ch.Routing.Chains, "via-vpn-other")
	ch.Reviewed, err = c.change(ch)
	if err != nil {
		t.Fatal(err)
	}
	ch.Apply = true
	if _, err = c.change(ch); err != nil || len(c.cfg.Exits) != 4 {
		t.Fatal(err)
	}
	if _, err = c.change(ch); err == nil {
		t.Fatal("stale edit")
	}
}

func TestOutletRestrictions(t *testing.T) {
	c := freshOutlet(t)
	for _, q := range []exitEdit{
		{Action: "add", Kind: "manual", Device: "../tun0"},
		{Action: "add", Kind: "manual", Device: "lo"},
		{Action: "add", Kind: "manual", Device: "wg0", Address: "192.0.2.1"},
		{Action: "add", Kind: "sota", Address: "127.0.0.1"},
		{Action: "add", Kind: "amnezia", Device: "amn0"},
		{Action: "add", Kind: "other"},
	} {
		ch := draftFor(t, c)
		ch.ExitEdits["vpn"] = q
		ch.Routing.Names["vpn"] = "vpn"
		ch.Probes["vpn"] = "https://example.org/"
		if _, err := c.change(ch); err == nil {
			t.Fatal(q)
		}
	}
	ch := draftFor(t, c)
	ch.ExitEdits["direct"] = exitEdit{Action: "remove"}
	if _, err := c.change(ch); err == nil {
		t.Fatal("deleted physical")
	}
	for _, body := range []string{`{"exitEdits":{"a":{"service":"evil.service"}}}`, `{"exitEdits":{"a":{"trayExecutable":"/bin/sh"}}}`} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "http://127.0.0.1:18782/api/config", strings.NewReader(body))
		c.panel(w, r, registration{Role: roleAdmin}, true)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "формат") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("POST", "http://127.0.0.1:18782/api/config", strings.NewReader(`{"discoverExits":true}`))
	w := httptest.NewRecorder()
	c.panel(w, r, registration{}, true)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
