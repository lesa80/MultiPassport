package main

import (
	"bytes"
	"context"
	"encoding/json"
	"multipassport.local/v2/internal/exits"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func freshConsole(t *testing.T) (*console, []byte) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	if err := os.Mkdir(filepath.Join(dir, "multipassport2"), 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../deploy/server.example.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := exits.Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.Workspace()
	cfg.FirstRun = true
	raw, _ = json.Marshal(cfg)
	path := filepath.Join(dir, "exits.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return &console{cfg: cfg, path: path}, raw
}
func TestSetupPreservesIdentity(t *testing.T) {
	c, raw := freshConsole(t)
	req := setupRequest{Revision: c.cfg.Revision(), Interfaces: []setupInterface{{Name: "Work", AutoLink: "unit:work.service", Probe: "https://example.org", Physical: true, Gateway: &setupEndpoint{"vpn.example.org", "tcp", 443}}}}
	links := []exitCandidate{{Kind: "auto", AutoLink: "unit:work.service", Device: "tun2", Physical: true}}
	first, err := setupProfile(raw, req, links)
	if err != nil {
		t.Fatal(err)
	}
	if first.FirstRun || len(first.SystemRoutes) != 1 || len(first.Groups) != 2 || !slices.Equal(first.DefaultQueue("default"), []string{"default"}) {
		t.Fatal(first)
	}
	links[0].Device = "tun5"
	next, err := setupProfile(raw, req, links)
	if err != nil || next.Revision() != first.Revision() {
		t.Fatal(err, next)
	}
	if _, err := setupProfile(raw, req, append(links, links...)); err == nil {
		t.Fatal("ambiguous owner")
	}
	if _, err := setupProfile(raw, req, nil); err == nil {
		t.Fatal("missing owner")
	}
	req.Interfaces[0].Gateway.Port = 0
	if _, err := setupProfile(raw, req, links); err == nil {
		t.Fatal("bad port")
	}
}
func TestSetupTrial(t *testing.T) {
	c, orig := freshConsole(t)
	req := setupRequest{Revision: c.cfg.Revision(), Action: "preview"}
	cfg, err := setupProfile(orig, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, role := range []string{roleClient, roleObserver} {
		w := httptest.NewRecorder()
		c.panel(w, httptest.NewRequest("POST", "/api/setup", strings.NewReader("{}")), registration{Role: role}, true)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	if _, err = c.setup(ctx, req); err != nil {
		t.Fatal(err)
	}
	req.Action = "test"
	if _, err = c.setup(ctx, req); err == nil {
		t.Fatal("no review")
	}
	for _, action := range []string{"rollback", "confirm"} {
		p, err := c.startSetup(ctx, cfg, orig, c.cfg.Revision(), "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.finishRoutes(routeDecision{p.info.ID, "confirm"}); err == nil {
			t.Fatal("confirmation before tests")
		}
		p.ready = true
		if _, err := c.finishRoutes(routeDecision{p.info.ID, action}); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(c.path)
		if (action == "rollback") != bytes.Equal(orig, raw) {
			t.Fatal(action)
		}
	}
	if c.cfg.FirstRun {
		t.Fatal("still pending")
	}
	if _, err := c.setup(ctx, setupRequest{Action: "discover"}); err == nil {
		t.Fatal("existing profile")
	}
}
func TestSetupSocketHint(t *testing.T) {
	line := "udp ESTAB 0 0 10.0.0.1:41000 203.0.113.12:2222 cgroup:/system.slice/work.service"
	if hint := endpointHint(line, "work.service"); hint == nil || hint.Port != 2222 {
		t.Fatal(hint)
	}
	if endpointHint(line, "other.service") != nil || endpointHint(line+"\n"+strings.Replace(line, "2222", "443", 1), "work.service") != nil {
		t.Fatal("unrelated or ambiguous socket")
	}
}
