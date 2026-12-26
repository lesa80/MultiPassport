package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"multipassport.local/v2/internal/device"
)

func TestAccessByDeviceCertificate(t *testing.T) {
	c := registeredConsole(t)
	b := c.clients
	create := clientChange{Action: "create", Label: "Laptop"}
	if _, err := c.manageClient(create); err != nil {
		t.Fatal(err)
	}
	r := b.records["Laptop"]
	if r.Role != roleClient {
		t.Fatal(r.Role)
	}
	key := filepath.Join(t.TempDir(), "device")
	if err := device.Generate(key, false); err != nil {
		t.Fatal(err)
	}
	tc, err := tls.LoadX509KeyPair(key, key)
	if err != nil {
		t.Fatal(err)
	}
	r.Certificate = tc.Certificate[0]
	leaf, err := x509.ParseCertificate(r.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	b.records[r.ID] = r
	for _, name := range []string{"Laptop", "Other", ""} {
		e := c.history.begin(name+".host", "default", "app", "rule")
		e.Source = name
		c.history.finish(e, nil)
	}
	h := c.clientHandler(b.primary)
	call := func(method, path, ip string, status int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/v1/panel/"+path, strings.NewReader("{}"))
		req.Host = device.ServerName
		req.Header.Set("Authorization", "Bearer "+c.key)
		req.Header.Set("X-MP-Role", "admin")
		req.RemoteAddr = ip + ":3210"
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		a, z := net.Pipe()
		defer a.Close()
		defer z.Close()
		req = req.WithContext(context.WithValue(req.Context(), incomingConn{}, a))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	const source = "192.168.1.3"
	for _, role := range []string{roleClient, roleObserver} {
		r.Role = role
		b.records[r.ID] = r
		raw := call("GET", "api/state", source, 200)
		var state struct {
			History struct{ Events []event }
			Access  struct{ Role string }
		}
		if err := json.Unmarshal([]byte(raw), &state); err != nil {
			t.Fatal(err)
		}
		if state.Access.Role != role || strings.Contains(raw, "\"clients\"") || strings.Contains(raw, "\"config\"") {
			t.Fatal(raw)
		}
		if role == roleClient && (len(state.History.Events) != 1 || state.History.Events[0].Source != "Laptop" || strings.Contains(raw, "\"rules\"")) {
			t.Fatal(raw)
		}
		if role == roleObserver && (len(state.History.Events) != 3 || !strings.Contains(raw, "\"rules\"")) {
			t.Fatal(raw)
		}
		for _, action := range []string{"config", "probe", "clients", "vpn", "managed-vpn"} {
			call("POST", "api/"+action, source, 403)
		}
	}
	edit := clientChange{Action: "edit", Label: r.Label, ID: r.ID, Source: source, Role: "bad", Serial: r.Serial}
	if _, err := c.manageClient(edit); err == nil {
		t.Fatal("unknown role")
	}
	edit.Role = roleAdmin
	if _, err := c.manageClient(edit); err != nil {
		t.Fatal(err)
	}
	call("GET", "api/state", "192.168.1.4", 403)
	call("POST", "api/clients", source, 400)     // Reached the admin handler, invalid edit.
	call("POST", "api/managed-vpn", source, 400) // Empty command must reach validation without starting a VPN.
	fresh, _, err := loadClients(c.path, c.cfg, nil, nil, b.primary, false)
	if err != nil || fresh.records[r.ID].Role != roleAdmin {
		t.Fatal("role not persisted", err)
	}
	edit.Serial++
	edit.Role = roleObserver
	if _, err := c.manageClient(edit); err == nil {
		t.Fatal("last admin lost")
	}
	r.Blocked = true
	b.records[r.ID] = r
	call("GET", "api/state", source, 403)
}
