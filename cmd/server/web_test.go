package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"multipassport.local/v2/internal/exits"
)

func fixture(t *testing.T) *console {
	t.Helper()
	raw, err := os.ReadFile("../../internal/exits/testdata/legacy-vpn.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := exits.Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return &console{cfg: cfg, path: path, key: "secret"}
}
func TestWebAccess(t *testing.T) {
	c := fixture(t)
	for _, tc := range []struct {
		host, key, origin string
		status            int
	}{
		{"evil.test:80", "secret", "http://evil.test:80", 403},
		{"127.0.0.1:80", "secret", "http://other", 403},
		{"127.0.0.1:80", "wrong", "http://127.0.0.1:80", 401},
		{"127.0.0.1:80", "secret", "http://127.0.0.1:80", 400},
	} {
		r := httptest.NewRequest("POST", "http://"+tc.host+"/api/config", strings.NewReader(`{"path":"forbidden"}`))
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Authorization", "Bearer "+tc.key)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatal(tc, w.Code)
		}
	}
}
func TestRuleApply(t *testing.T) {
	c := fixture(t)
	rev := c.cfg.Revision()
	ch := changes{Revision: rev, Groups: c.cfg.Groups, Timeout: 7, Rules: []exits.Rule{
		{Name: "Точная", Match: "test.example.org", Via: "direct", Port: 443},
		{Name: "Зона", Match: "*.org", Via: "external"},
		{Name: "Сеть", Match: "10.0.0.0/8", Via: "corporate"},
	}}
	next, err := c.change(ch)
	if err != nil || c.config().Revision() != rev || next == rev {
		t.Fatal(next, err)
	}
	ch.Apply = true
	if _, err = c.change(ch); err != nil {
		t.Fatal(err)
	}
	if _, err = c.change(ch); err == nil {
		t.Fatal("stale write")
	}
	for dst, want := range map[string]string{"test.example.org:443": "direct", "test.example.org:80": "external", "10.1.2.3:1234": "corporate", "example.com:443": "default"} {
		if via, _ := c.config().Select("auto", dst); via != want {
			t.Fatal(dst, via)
		}
		if via, _ := c.config().Select("ngate", dst); via != "ngate" {
			t.Fatal(via)
		}
	}
	ch.Revision = next
	ch.Rules[0].Match = "*"
	if _, err = c.change(ch); err == nil || c.config().Revision() != next {
		t.Fatal("invalid rule")
	}
	if _, err = os.Stat(c.path + ".bak"); err != nil {
		t.Fatal(err)
	}
}
func TestHistory(t *testing.T) {
	var h history
	active := h.begin("x", "via", "test", "")
	for i := 0; i < 320; i++ {
		h.finish(h.begin("x", "via", "test", ""), fmt.Errorf("error"))
	}
	data := h.snapshot()
	if len(data["events"].([]event)) != 301 || data["errors"] != 320 || data["active"] != 1 {
		t.Fatal("invalid history")
	}
	h.finish(active, nil)
}
func TestFailedProbe(t *testing.T) {
	c := fixture(t)
	c.slots = make(chan struct{}, 1)
	if _, err := c.probe(context.Background(), "unknown", "https://example.org"); err == nil {
		t.Fatal("unknown exit")
	}
	if _, err := checkURL("https://name:secret@example.org"); err == nil {
		t.Fatal("credentials")
	}
}

// Exercise the full menu flow without touching the user's real D-Bus.
func TestMenuPreviewAndApply(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("PATH", dir)
	if err := os.Mkdir(filepath.Join(dir, "multipassport2"), 0700); err != nil {
		t.Fatal(err)
	}
	c := fixture(t)
	e := c.cfg.Exits["ngate"]
	e.GatewayClient, _ = os.Executable()
	c.cfg.Exits["ngate"] = e
	t.Setenv("TEST_PID", fmt.Sprint(os.Getpid()))
	t.Setenv("EVENT", filepath.Join(dir, "event"))
	script := `#!/bin/sh
case "$*" in
 *RegisteredStatusNotifierItems*) echo '{"data":[":1.100"]}' ;;
 *GetConnectionUnixProcessID*) echo "{\"data\":[$TEST_PID]}" ;;
 *" Menu") echo '{"data":"/MenuBar"}' ;;
 *GetLayout*) echo '{"data":[1,[0,{},[{"data":[11,{"label":{"data":"_Disconnect"}},[]]}]]]}' ;;
 *" Event "*) echo "$*" > "$EVENT" ;;
 *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "busctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	rev := c.cfg.Revision()
	if _, err := c.manage(context.Background(), "ngate", "disconnect", false, rev); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(os.Getenv("EVENT")); !os.IsNotExist(err) {
		t.Fatal("preview clicked")
	}
	if _, err := c.manage(context.Background(), "ngate", "disconnect", true, rev); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(os.Getenv("EVENT"))
	if err != nil || !strings.Contains(string(data), "11 clicked") {
		t.Fatal(string(data), err)
	}
}

func TestDeviceRulesHotReload(t *testing.T) {
	c := fixture(t)
	mac := enrollment{Device: "MacBook", Listen: "192.168.1.2:18784", Source: "192.168.1.3", Checks: []string{"test.example.org:443"}, PublicTCP: "default", BindingRevision: strings.Repeat("a", 64)}
	other := mac
	other.Device = "Office"
	other.Listen = "192.168.1.2:18785"
	other.BindingRevision = ""
	c.devices = []enrollment{mac, other}
	ch := changes{Revision: c.cfg.Revision(), Groups: c.cfg.Groups, Timeout: 7, Apply: true, Rules: []exits.Rule{
		{Name: "Общее", Match: "*.example.org", Via: "direct", Port: 443},
		{Name: "Приложение", Match: "test.example.org", Device: "MacBook", App: "Chrome", Via: "external", Port: 443},
		{Name: "Подсеть", Match: "10.0.0.0/8", Device: "MacBook", Private: true, Via: "corporate"},
	}}
	rev, err := c.change(ch)
	if err != nil {
		t.Fatal(err)
	}
	g := gateway{server: server{c}, profile: mac}
	before := g.session(c.config())
	if len(before.Targets) != 3 || before.Revision != mac.BindingRevision || before.RulesRevision == "" {
		t.Fatal(before)
	}
	for _, tc := range []struct {
		p               enrollment
		addr, app, want string
	}{
		{mac, "test.example.org:443", "Chrome", "external"},
		{mac, "test.example.org:443", "Firefox", "direct"},
		{other, "test.example.org:443", "Chrome", "direct"},
		{other, "10.10.1.1:22", "Chrome", ""},
		{mac, "10.10.1.1:22", "Chrome", "corporate"},
		{mac, "test.example.org:80", "Chrome", ""},
	} {
		rule, ok := tc.p.effective(c.config()).selectGrant(tc.addr, tc.app)
		if rule.Via != tc.want || (tc.want != "") != ok {
			t.Fatal(tc, rule)
		}
	}
	if v, _ := c.config().Select("auto", "10.10.1.1:22"); v != "default" {
		t.Fatal("leaked device rule")
	}
	ch.Revision = rev
	ch.Rules[1].Via = "corporate"
	if _, err = c.change(ch); err != nil {
		t.Fatal(err)
	}
	after := g.session(c.config())
	r, _ := mac.effective(c.config()).selectGrant("test.example.org:443", "Chrome")
	if r.Via != "corporate" || before.Revision != after.Revision || before.RulesRevision == after.RulesRevision {
		t.Fatal(r, after)
	}
	ch.Revision = after.RulesRevision
	for _, bad := range []exits.Rule{{Name: "Повтор", Match: "*.example.org", Via: "external", Port: 443}, {Name: "Ошибка", Device: "unknown", Match: "foo.org", Via: "direct"}, {Name: "Утечка", Private: true, Match: "*.test", Via: "direct"}} {
		attempt := ch
		attempt.Rules = append(ch.Rules, bad)
		if _, err = c.change(attempt); err == nil {
			t.Fatal(bad)
		}
	}
	ch.Rules = ch.Rules[1:]
	if _, err = c.change(ch); err == nil {
		t.Fatal("removed TUN heartbeat")
	}
}

func TestDeviceQueueApply(t *testing.T) {
	c, _ := transportFixture(t)
	mac := enrollment{Device: "MacBook", Listen: "192.168.1.2:18784", Source: "192.168.1.3", Checks: []string{"test.example.org:443"}, PublicTCP: "default"}
	c.devices = []enrollment{mac}
	cfg := c.cfg.Migrate(nil)
	ch := changes{Revision: c.cfg.Revision(), Groups: cfg.Groups, Routing: cfg.Routing, Timeout: 7, Rules: []exits.Rule{
		{Device: mac.Device, Match: "test.example.org", Via: "external", FallbackGroups: []string{"secondary", "default"}, Port: 443},
	}}
	apply := func() {
		t.Helper()
		rev, err := c.change(ch)
		if err != nil {
			t.Fatal(err)
		}
		verified := ch
		verified.Reviewed = rev
		verified.Apply = true
		if _, err = c.change(verified); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	g := gateway{server: server{c}, profile: mac}
	before := g.session(c.config())
	ch.Revision = c.config().Revision()
	ch.Rules[0].FallbackGroups = []string{"default", "secondary"}
	apply()
	after := g.session(c.config())
	policy := mac.effective(c.config())
	selected, ok := policy.selectGrant("test.example.org:443", "Browser")
	if !ok || selected.Via != "external" || !slices.Equal(selected.FallbackGroups, []string{"default", "secondary"}) || before.RulesRevision == after.RulesRevision || before.Revision != after.Revision {
		t.Fatal(selected, after)
	}
	if _, ok := policy.selectGrant("test.example.org:80", "Browser"); ok {
		t.Fatal("wrong port")
	}
	ch.Revision = c.config().Revision()
	ch.Rules[0].FallbackGroups = []string{"missing"}
	if _, err := c.change(ch); err == nil || c.config().Revision() != ch.Revision {
		t.Fatal("invalid queue applied")
	}
	ch.Rules[0].Via = "auto"
	ch.Rules[0].FallbackGroups = nil
	for _, order := range [][]string{{"secondary", "default"}, {"external", "secondary"}} {
		ch.Revision = c.config().Revision()
		ch.Routing.DefaultGroups = order
		apply()
		policy = mac.effective(c.config())
		selected, ok = policy.selectGrant("test.example.org:443", "Browser")
		if !ok || !selected.inheritQueue || selected.fallback || selected.Rule != ch.Rules[0].Condition() ||
			selected.Via != order[0] || !slices.Equal(selected.FallbackGroups, order[1:]) {
			t.Fatal(selected, order)
		}
		if _, ok := policy.selectGrant("test.example.org:80", "Browser"); ok {
			t.Fatal("shared queue relaxed the port restriction")
		}
		if c.config().Rules[0].Via != "auto" || g.session(c.config()).Revision != before.Revision {
			t.Fatal("lost queue binding or changed device identity")
		}
	}
}
