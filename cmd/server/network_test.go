package main

import (
	"bytes"
	"context"
	"encoding/json"
	"multipassport.local/v2/internal/exits"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNetworkReviewAndApply(t *testing.T) {
	c := fixture(t)
	c.network.path = filepath.Join(t.TempDir(), "net.sock")
	ln, err := net.Listen("unix", c.network.path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	digest := strings.Repeat("a", 64)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var q networkCommand
			json.NewDecoder(conn).Decode(&q)
			s := networkStatus{Reviewed: digest, Rows: make([]networkRow, len(q.Targets))}
			if q.Action == "apply" && q.Reviewed != digest {
				s.Failure = "unexpected unreviewed apply"
			}
			json.NewEncoder(conn).Encode(s)
			conn.Close()
		}
	}()
	rules := []exits.SystemRoute{{Kind: "return", Protocol: "udp", Port: 5201}}
	ch := changes{SystemRoutes: &rules, Revision: c.cfg.Revision()}
	ctx := context.Background()
	before, _ := os.ReadFile(c.path)
	check, err := c.changeNetwork(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	ch.Apply = true
	if _, err = c.changeNetwork(ctx, ch); err == nil {
		t.Fatal("missing review")
	}
	ch.Reviewed = check.Reviewed
	rules[0].Port++
	if _, err = c.changeNetwork(ctx, ch); err == nil {
		t.Fatal("edited after preview")
	}
	rules[0].Port--
	if now, _ := os.ReadFile(c.path); string(before) != string(now) {
		t.Fatal("preview changed file")
	}
	data, _ := json.Marshal(ch)
	for _, role := range []string{roleClient, roleObserver, roleAdmin} {
		r := httptest.NewRequest("POST", "/api/config", strings.NewReader(string(data)))
		w := httptest.NewRecorder()
		c.panel(w, r, registration{Role: role}, true)
		if role == roleAdmin && w.Code != 200 || role != roleAdmin && w.Code != 403 {
			t.Fatal(role, w.Code, w.Body.String())
		}
	}
	if _, err = c.changeNetwork(ctx, ch); err == nil {
		t.Fatal("stale revision")
	}
	if backup, _ := os.ReadFile(c.path + ".bak"); string(before) != string(backup) {
		t.Fatal("lost backup")
	}
	if c.cfg.SystemRoutes[0].Port != 5201 {
		t.Fatal(c.cfg)
	}
	ch.Revision = c.cfg.Revision()
	rules = []exits.SystemRoute{}
	ch.Apply = false
	check, err = c.changeNetwork(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	ch.Apply = true
	ch.Reviewed = check.Reviewed
	if _, err = c.changeNetwork(ctx, ch); err != nil {
		t.Fatal(err)
	}
	if c.cfg.Revision() != (fixture(t)).cfg.Revision() {
		t.Fatal("unexpected change to legacy settings")
	}
}

func TestDNSBindingAdminReviewsOnlyServerDetectedNetwork(t *testing.T) {
	c := fixture(t)
	c.network.path = filepath.Join(t.TempDir(), "dns.sock")
	ln, err := net.Listen("unix", c.network.path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	applied := make(chan string, 3)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var q networkCommand
			json.NewDecoder(conn).Decode(&q)
			s := networkStatus{Reviewed: strings.Repeat("c", 64), Rows: []networkRow{}, Binding: &dnsBinding{}}
			if q.BindDNS == "capture" {
				s.Binding.Pin = &dnsIdentity{Device: "lan", Source: "192.168.8.55", Gateway: "192.168.8.1", MAC: "aa:bb:cc:dd:ee:ff", Resolvers: []string{"192.168.8.1"}}
			}
			if q.Action == "apply" {
				if q.Reviewed != s.Reviewed {
					s.Failure = "not approved"
				}
				applied <- q.BindDNS
			}
			json.NewEncoder(conn).Encode(s)
			conn.Close()
		}
	}()
	req := dnsRequest{Revision: c.cfg.Revision(), Action: "capture"}
	post := func(role string, body any, code int) networkStatus {
		t.Helper()
		data, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/api/dns-binding", strings.NewReader(string(data)))
		w := httptest.NewRecorder()
		c.panel(w, r, registration{Role: role}, true)
		if w.Code != code {
			t.Fatalf("got %d for %s, want %d: %s", w.Code, role, code, w.Body.String())
		}
		var s networkStatus
		if code == 200 && json.Unmarshal(w.Body.Bytes(), &s) != nil {
			t.Fatal("bad reply")
		}
		return s
	}
	for _, role := range []string{roleClient, roleObserver} {
		post(role, req, 403)
	}
	post(roleAdmin, map[string]string{"action": "capture", "revision": req.Revision, "mac": "aa:bb:cc:dd:ee:ff"}, 400)
	plan := post(roleAdmin, req, 200)
	if plan.Binding == nil || plan.Binding.Pin == nil || plan.Binding.Pin.Device != "lan" || plan.Reviewed == "" {
		t.Fatal(plan)
	}
	req.Apply = true
	post(roleAdmin, req, 400)
	req.Reviewed = plan.Reviewed
	req.Action = "clear"
	post(roleAdmin, req, 400)
	req.Action = "capture"
	if len(applied) != 0 {
		t.Fatal("changed before review")
	}
	post(roleAdmin, req, 200)
	if len(applied) != 1 || <-applied != "capture" {
		t.Fatal("capture missing")
	}
	req.Revision = "stale"
	post(roleAdmin, req, 400)
}

func TestWizardTemporaryReplyAndDNS(t *testing.T) {
	c := fixture(t)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Dir(c.path))
	if err := os.Mkdir(filepath.Join(filepath.Dir(c.path), "multipassport2"), 0700); err != nil {
		t.Fatal(err)
	}
	c.network.path = filepath.Join(filepath.Dir(c.path), "route.sock")
	l, err := net.Listen("unix", c.network.path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	writes := make(chan networkCommand, 12)
	go func() {
		for {
			conn, e := l.Accept()
			if e != nil {
				return
			}
			var q networkCommand
			json.NewDecoder(conn).Decode(&q)
			status := networkStatus{Rows: make([]networkRow, len(q.Targets)), Reviewed: strings.Repeat("e", 64), Binding: &dnsBinding{}}
			if q.BindDNS == "capture" {
				status.Binding.Pin = &dnsIdentity{Device: "lan"}
			}
			if q.Action == "apply" {
				writes <- q
				if q.BindDNS == "clear" {
					status.Failure = "test rejected"
				}
			}
			json.NewEncoder(conn).Encode(status)
			conn.Close()
		}
	}()
	ctx := context.Background()
	apply := func(rows []exits.SystemRoute, bind string, wantError bool) networkStatus {
		t.Helper()
		ch := changes{Revision: c.cfg.Revision(), SystemRoutes: &rows, BindDNS: bind}
		check, e := c.changeNetwork(ctx, ch)
		if e != nil {
			t.Fatal(e)
		}
		ch.Apply = true
		ch.Reviewed = check.Reviewed
		result, e := c.changeNetwork(ctx, ch)
		if (e != nil) != wantError {
			t.Fatal(e, wantError)
		}
		return result
	}
	ssh := exits.SystemRoute{Kind: "return", Protocol: "tcp", Port: 22}
	rules := []exits.SystemRoute{ssh}
	apply(rules, "", false)
	<-writes
	p := apply(nil, "", false)
	if p.Confirmation == nil || len(c.cfg.SystemRoutes) != 1 {
		t.Fatal("committed early")
	}
	<-writes
	if _, e := c.finishRoutes(routeDecision{ID: "stale", Action: "confirm"}); e == nil {
		t.Fatal("wrong confirmation")
	}
	if _, e := c.finishRoutes(routeDecision{ID: p.Confirmation.ID, Action: "rollback"}); e != nil {
		t.Fatal(e)
	}
	if q := <-writes; len(q.Targets) != 1 || q.Targets[0].Port != 22 {
		t.Fatal("not restored")
	}
	// Let the real callback expire without waiting for the production deadline.
	apply(nil, "", false)
	<-writes
	c.mu.Lock()
	c.network.pending.timer.Reset(20 * time.Millisecond)
	c.mu.Unlock()
	select {
	case q := <-writes:
		if len(q.Targets) != 1 || q.Targets[0].Port != 22 {
			t.Fatal("expiry did not restore SSH")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing automatic rollback")
	}
	c.mu.Lock()
	stillPending := c.network.pending != nil
	c.mu.Unlock()
	if stillPending {
		t.Fatal("expired trial still pending")
	}

	rules[0].Disabled = true
	p = apply(rules, "", false)
	if q := <-writes; len(q.Targets) != 0 {
		t.Fatal("disabled route still active")
	}
	if _, e := c.finishRoutes(routeDecision{ID: p.Confirmation.ID, Action: "confirm"}); e != nil || !c.cfg.SystemRoutes[0].Disabled {
		t.Fatal(e)
	}
	active := append(rules, exits.SystemRoute{Kind: "dns", Exit: "direct"})
	before, _ := os.ReadFile(c.path)
	apply(active, "clear", true)
	if file, _ := os.ReadFile(c.path); !bytes.Equal(file, before) {
		t.Fatal("profile changed after DNS rejection")
	}
	<-writes
	<-writes
	apply(active, "capture", false)
	if q := <-writes; q.BindDNS != "capture" || len(q.Targets) != 1 || q.Targets[0].Kind != "dns" {
		t.Fatal("not one command", q)
	}
	if _, e := c.changeNetwork(ctx, changes{Revision: c.cfg.Revision(), SystemRoutes: &active, BindDNS: "manual"}); e == nil {
		t.Fatal("untrusted network")
	}
}

func TestRouteOptionsOnlyReadFirewallStatus(t *testing.T) {
	c := fixture(t)
	c.network.path = filepath.Join(t.TempDir(), "options.sock")
	listener, err := net.Listen("unix", c.network.path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	req := httptest.NewRequest("GET", "http://127.0.0.1:18782/api/route-options", nil)
	w := httptest.NewRecorder()
	c.panel(w, req, registration{Role: "client"}, true)
	if w.Code != 403 {
		t.Fatal("non-admin", w.Code)
	}
	done := make(chan bool, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- false
			return
		}
		defer conn.Close()
		var command map[string]any
		json.NewDecoder(conn).Decode(&command)
		done <- len(command) == 1 && command["action"] == "dnsStatus"
		json.NewEncoder(conn).Encode(map[string]string{"dnsBlock": "detected"})
	}()
	w = httptest.NewRecorder()
	c.panel(w, req, registration{Role: roleAdmin}, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "detected") || !<-done {
		t.Fatal(w.Code, w.Body.String())
	}
}
