package main

import (
	"multipassport.local/v2/internal/exits"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagedBinding(t *testing.T) {
	b := managedBinding{"edge", "tunnel.service", "8.8.8.8", 443}
	c := exits.Config{Exits: map[string]exits.Exit{"net": {Type: "physical"}, "edge": {Type: "vpn", AutoLink: "unit:tunnel.service", Service: "tunnel.service", Transport: "net"}},
		SystemRoutes: []exits.SystemRoute{{Kind: "gateway", Auto: true, Exit: "edge"}}}
	if !b.matches(c) || b.routeDisabled(c) {
		t.Fatal("valid")
	}
	c.SystemRoutes[0].Disabled = true
	if b.matches(c) || !b.routeDisabled(c) {
		t.Fatal("disabled")
	}
	c.SystemRoutes[0].Auto = false
	if b.routeDisabled(c) {
		t.Fatal("manual route")
	}
	c.SystemRoutes[0].Auto = true
	c.SystemRoutes[0].Disabled = false
	b.Unit = "other.service"
	if b.matches(c) {
		t.Fatal("wrong service")
	}
}

func TestManagedEndpoint(t *testing.T) {
	c := fixture(t)
	for _, tc := range []struct {
		auth, origin, body string
		code               int
	}{
		{"wrong", "http://127.0.0.1:88", "{}", 401},
		{"secret", "http://other", "{}", 403},
		{"secret", "http://127.0.0.1:88", `{"action":"connect","password":"fake"}`, 400},
		{"secret", "http://127.0.0.1:88", `{"action":"exec"}`, 400},
		{"secret", "http://127.0.0.1:88", `{"action":"connect","id":"unknown"}`, 400},
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:88/api/managed-vpn", strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer "+tc.auth)
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
