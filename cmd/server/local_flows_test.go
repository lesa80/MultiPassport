package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
)

func TestDeviceRoute(t *testing.T) {
	cfg := exits.Config{Groups: map[string][]string{"default": {"wan"}}, Rules: []exits.Rule{
		{Match: "*.example.org", Via: "default"},
		{Match: "media.example.org", Device: "Mac", Protocol: "udp", Port: 10000, LocalInterface: "wifi"},
	}}
	actor := registration{ID: "Mac", Source: "192.168.1.2", Settings: &device.ClientSettings{Scope: "full", UDP: "rules"}}
	c := &console{cfg: cfg}
	g := gateway{server: server{c}, profile: actor.profile()}
	s := g.session(cfg)
	if len(s.Groups) != 0 || !s.HasLocalRules() {
		t.Fatal(s)
	}
	target := "media.example.org:10000"
	for _, netw := range []string{"tcp4", "udp4"} {
		m, local := s.LocalRule(target, "Chrome", netw, nil)
		if local != (netw == "udp4") || local && m.LocalInterface != "wifi" {
			t.Fatal(netw, m)
		}
	}
	scoped, check, err := s.HealthCheck("")
	if err != nil || scoped || !check("media.example.org:443") {
		t.Fatal(scoped, err)
	}
	if _, local := s.LocalRule("media.example.org:443", "Chrome", "udp4", nil); local {
		t.Fatal("other port matched")
	}
	if _, local := (&gateway{profile: registration{ID: "Other"}.profile()}).session(cfg).LocalRule(target, "Chrome", "udp4", nil); local {
		t.Fatal("wrong device")
	}
	old := cfg
	old.Rules = cfg.Rules[:1]
	if g.session(old).Revision != s.Revision || g.session(old).RulesRevision == s.RulesRevision {
		t.Fatal("rule refresh must not change the binding")
	}
	req := httptest.NewRequest("CONNECT", target, nil)
	req.RemoteAddr = actor.Source + ":12345"
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}
	for k, v := range map[string]string{"Version": "2", "Network": "udp4", "App": "TWFj", "Flow": strings.Repeat("a", 32), "Revision": s.Revision} {
		req.Header.Set("X-MP-"+k, v)
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req)
	if w.Code != 409 {
		t.Fatal("gateway did not reject proxied direct traffic", w.Code, w.Body.String())
	}
	report := device.LocalReport{ID: strings.Repeat("a", 32), Network: "udp4", App: "Chrome", Target: target, Remote: "192.0.2.10:10000", Interface: "en5", Up: 33}
	send := func(r device.LocalReport) {
		raw, _ := json.Marshal([]device.LocalReport{r})
		req := httptest.NewRequest("POST", "https://"+device.ServerName+"/v1/local-flows", bytes.NewReader(raw))
		w := httptest.NewRecorder()
		c.localFlows(w, req, actor)
		if w.Code != 204 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	bad := report
	bad.Network = "tcp4"
	send(bad)
	bad = report
	bad.Remote = "10.2.3.4:10000"
	send(bad)
	bad = report
	bad.Interface = "utun3"
	send(bad)
	if c.history.next != 0 {
		t.Fatal("accepted unrelated flow")
	}
	send(report)
	send(report)
	if len(c.history.active) != 1 || c.history.sent != 33 {
		t.Fatal("duplicate report")
	}
	report.Ended = true
	report.Down = 88
	send(report)
	row := c.history.snapshot()["events"].([]event)[0]
	if row.Source != "Mac" || row.Down != 88 || row.Up != 33 || row.End == 0 || row.Exit != "@device" || row.Device != "en5" || row.Condition != "media.example.org:10000" {
		t.Fatal(row)
	}
	report.ID = strings.Repeat("b", 32)
	report.Ended = false
	send(report)
	c.history.expireLocal(time.Now().Add(time.Minute))
	if len(c.history.active) != 0 || c.history.errors != 1 {
		t.Fatal("stale activity")
	}
}
