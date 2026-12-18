package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/peerroute"
)

func transportFixture(t *testing.T) (*console, changes) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("PATH", dir)
	if err := os.Mkdir(filepath.Join(dir, "multipassport2"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\necho '[]'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c := fixture(t)
	return c, changes{Revision: c.cfg.Revision(), Groups: c.cfg.Groups, Timeout: c.cfg.TimeoutSeconds}
}

func TestTransportReviewAndApply(t *testing.T) {
	c, ch := transportFixture(t)
	original := c.config()
	off := false
	ch.Transports = map[string]transportEdit{"sota": {Transport: "direct", WiFiOnly: &off}}
	body, _ := json.Marshal(ch)
	req := httptest.NewRequest("POST", "http://127.0.0.1:18782/api/config", bytes.NewReader(body))
	req.Header.Set("Origin", "http://127.0.0.1:18782")
	req.Header.Set("Authorization", "Bearer "+c.key)
	w := httptest.NewRecorder()
	c.ServeHTTP(w, req)
	var report transportReport
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Revision == "" ||
		len(report.Paths) != 2 || report.Paths[0].ID != "amnezia" || report.Paths[1].ID != "sota" ||
		report.Paths[0].Error == "" {
		t.Fatal(w.Code, w.Body.String())
	}
	if c.config().Revision() != ch.Revision {
		t.Fatal("preview changed live configuration")
	}
	ch.Apply = true
	if _, err := c.change(ch); err == nil {
		t.Fatal("accepted unreviewed change")
	}
	ch.Reviewed = report.Revision
	lock, err := vpnLock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.change(ch); err == nil {
		t.Fatal("saved during reconnect")
	}
	lock.Close()
	ch.Timeout++
	if _, err = c.change(ch); err == nil {
		t.Fatal("different draft applied")
	}
	ch.Timeout--
	if rev, err := c.change(ch); err != nil || rev != report.Revision {
		t.Fatal(rev, err)
	}
	if _, err = c.change(ch); err == nil {
		t.Fatal("accepted stale changes")
	}
	for name, want := range map[string]string{c.path: report.Revision, c.path + ".bak": ch.Revision} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := exits.Load(bytes.NewReader(data))
		if err != nil || cfg.Revision() != want {
			t.Fatal(name, err)
		}
	}
	if c.config().Exits["sota"].WiFiOnly || !original.Exits["sota"].WiFiOnly {
		t.Fatal("mutated old snapshot")
	}
}

func TestTransportValidation(t *testing.T) {
	c, ch := transportFixture(t)
	off := false
	empty, bad := "", "not-an-ip"
	for _, edit := range []map[string]transportEdit{
		{"direct": {Transport: "sota"}}, {"missing": {Transport: "direct"}},
		{"amnezia": {Transport: "external"}}, {"amnezia": {Transport: "amnezia"}},
		{"amnezia": {Transport: ""}}, {"ngate": {Transport: "sota"}},
		{"sota": {Transport: "amnezia", WiFiOnly: &off}}, // cycle
		{"sota": {Transport: "ngate"}},                   // wifiOnly on a VPN
		{"amnezia": {Transport: "direct", Peer: &bad}},
		{"amnezia": {Transport: "direct", Peer: &empty}},
		{"sota": {Transport: "direct", Peer: &empty}},
	} {
		ch.Transports = edit
		if _, err := c.change(ch); err == nil {
			t.Fatal("accepted", edit)
		}
	}
	if ch.Revision != c.config().Revision() {
		t.Fatal("invalid draft persisted")
	}
	peer := "192.0.2.1"
	ch.Transports = map[string]transportEdit{"amnezia": {Transport: "direct", Peer: &peer}, "sota": {Transport: "amnezia", WiFiOnly: &off}}
	cfg, err := c.configure(ch)
	if err != nil {
		t.Fatal(err)
	}
	path, err := cfg.Chain("sota")
	if err != nil || !slices.Equal(path, []string{"direct", "amnezia", "sota"}) || !cfg.Exits["amnezia"].VerifyPeerLog || cfg.Exits["amnezia"].Peer != peer {
		t.Fatal(path, err)
	}
}

type testPeer struct {
	parent  string
	reject  bool
	changes []string
}

func (p *testPeer) Status() peerroute.Result {
	return peerroute.Result{ID: "amnezia", Device: p.parent}
}
func (p *testPeer) Sync(cfg exits.Config, preview bool) peerroute.Result {
	parent := cfg.Exits["amnezia"].Transport
	if !preview {
		p.changes = append(p.changes, parent)
		if p.reject && parent == "direct" {
			return peerroute.Result{Error: "unavailable"}
		}
		p.parent = parent
	}
	return peerroute.Result{ID: "amnezia", Device: parent}
}
func TestPeerRouteTransaction(t *testing.T) {
	c, ch := transportFixture(t)
	p := &testPeer{parent: "sota"}
	c.route = p
	c.peerID = "amnezia"
	ch.Transports = map[string]transportEdit{"amnezia": {Transport: "direct"}}
	report, err := c.preview(context.Background(), ch)
	if err != nil || report.Peer == nil || report.Peer.Device != "direct" || len(p.changes) > 0 {
		t.Fatal(err, report, p)
	}
	ch.Apply = true
	ch.Reviewed = report.Revision
	p.reject = true
	if _, err = c.change(ch); err == nil || !slices.Equal(p.changes, []string{"direct", "sota"}) || c.cfg.Revision() != ch.Revision {
		t.Fatal(err, p)
	}
	p.reject = false
	if _, err = c.change(ch); err != nil || p.parent != "direct" || c.cfg.Revision() != report.Revision {
		t.Fatal(err, p)
	}
}

func TestRoutingEditor(t *testing.T) {
	c, ch := transportFixture(t)
	n := c.cfg.Migrate(nil)
	ch.Routing = n.Routing
	ch.Groups = n.Groups
	key := n.Groups["external"][0]
	n.Routing.Chains[key] = []string{"direct", "amnezia"}
	p := &testPeer{parent: "sota"}
	c.route = p
	c.peerID = "amnezia"
	report, err := c.preview(context.Background(), ch)
	if err != nil || report.Peer == nil || report.Edits["amnezia"].Transport != "direct" || p.parent != "sota" {
		t.Fatal(report, err)
	}
	ch.Apply = true
	ch.Reviewed = report.Revision
	ch.Routing.Names[key] = "Другая цепочка"
	if _, err := c.change(ch); err == nil {
		t.Fatal("wrong preview")
	}
	ch.Routing.Names[key] = n.Routing.Names["amnezia"]
	if _, err := c.change(ch); err != nil || p.parent != "direct" {
		t.Fatal(err, p)
	}
}
