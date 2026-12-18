package main

import (
	"context"
	"errors"
	"multipassport.local/v2/internal/exits"
	"strings"
	"testing"
	"time"
)

var policyForTest = exits.HealthPolicy{Interval: 30, Threshold: 3, Cooldown: 300, AutoReconnect: true, ConfirmURL: "https://example.org/"}

func TestHealthWindow(t *testing.T) {
	s := healthStatus{}
	p := policyForTest
	now := time.Now()
	failure := func() bool { return s.record(now, p, "failed", "timeout") }
	if failure() || failure() {
		t.Fatal("premature")
	}
	s.record(now, p, "inactive", "disconnected")
	if failure() || failure() || !failure() {
		t.Fatal(s)
	}
	s.Attempts = 1
	s.RetryAt = now.Add(300 * time.Second).UnixMilli()
	if failure() || s.State != "cooldown" {
		t.Fatal(s)
	}
	now = now.Add(301 * time.Second)
	if !failure() {
		t.Fatal(s)
	}
	s.Attempts = 2
	if failure() || s.State != "paused" {
		t.Fatal(s)
	}
	s.record(now, p, "ok", "200")
	if s.Failures != 0 || s.Attempts != 0 {
		t.Fatal(s)
	}
	p.AutoReconnect = false
	for i := 0; i < 10; i++ {
		if failure() {
			t.Fatal("monitor-only restarted")
		}
	}
}

func TestIndependentProbes(t *testing.T) {
	check := func(raw string) (string, error) {
		if strings.Contains(raw, "example.org") {
			return "HTTP 403", nil
		}
		return "", errors.New("DNS timeout")
	}
	p := policyForTest
	if s, _ := measure(p, "https://one.test/", check); s != "partial" {
		t.Fatal(s)
	}
	if s, _ := measure(p, p.ConfirmURL, check); s != "ok" {
		t.Fatal(s)
	}
	p.ConfirmURL = "https://two.test/"
	if s, msg := measure(p, "https://one.test/", check); s != "failed" || !strings.Contains(msg, "DNS timeout") {
		t.Fatal(s, msg)
	}
}

type trayMock struct {
	connected bool
	actions   string
}

func (t *trayMock) Action() (string, int, error) {
	if t.connected {
		return "disconnect", 1, nil
	}
	return "connect", 1, nil
}
func (t *trayMock) DisconnectActive() error { t.actions += "down"; t.connected = false; return nil }
func (t *trayMock) Set(on bool) error       { t.actions += "up"; t.connected = on; return nil }
func TestRecoveryCycle(t *testing.T) {
	tr := &trayMock{}
	wait := func(_ time.Duration, f func() error) error { return f() }
	ok := func() error { return nil }
	if restartVPN(tr, ok, ok, wait) == nil || tr.actions != "" {
		t.Fatal(tr)
	}
	tr.connected = true
	if err := restartVPN(tr, ok, ok, wait); err != nil || tr.actions != "downup" || !tr.connected {
		t.Fatal(err, tr)
	}
	failed := func() error { return errors.New("timeout") }
	if restartVPN(tr, failed, ok, wait) == nil || tr.actions != "downupdownup" || !tr.connected {
		t.Fatal("interrupted restore", tr)
	}
	cfg := fixture(t).cfg
	if checkChildren(cfg, "sota", func(exits.Exit) error { return failed() }) == nil {
		t.Fatal("restarted parent")
	}
	if err := checkChildren(cfg, "sota", func(exits.Exit) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
func TestHealthSettings(t *testing.T) {
	c, ch := transportFixture(t)
	ch.Routing = c.cfg.Migrate(nil).Routing
	ch.Groups = c.cfg.Migrate(nil).Groups
	p := policyForTest
	for _, invalid := range []string{"", c.cfg.Exits["amnezia"].Probe, "http://insecure.test/", "https://127.0.0.1/", "https://a.test/?secret=x"} {
		p.ConfirmURL = invalid
		ch.Health = map[string]exits.HealthPolicy{"amnezia": p}
		if _, err := c.configure(ch); err == nil {
			t.Fatal(invalid)
		}
	}
	ch.Health = map[string]exits.HealthPolicy{"ngate": policyForTest}
	if _, err := c.configure(ch); err == nil {
		t.Fatal("gateway recovery")
	}
	ch.Health = map[string]exits.HealthPolicy{"amnezia": policyForTest}
	rev, err := c.change(ch)
	if err != nil || c.cfg.Health != nil {
		t.Fatal(err)
	}
	ch.Apply = true
	ch.Reviewed = rev
	if _, err = c.change(ch); err != nil || c.cfg.Health["amnezia"] != policyForTest {
		t.Fatal(err)
	}
	ch.Revision = rev
	ch.Apply = false
	ch.Health = map[string]exits.HealthPolicy{}
	ch.Reviewed, err = c.change(ch)
	if err != nil {
		t.Fatal(err)
	}
	ch.Apply = true
	if _, err = c.change(ch); err != nil || len(c.cfg.Health) > 0 {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.runHealth(ctx)
}
