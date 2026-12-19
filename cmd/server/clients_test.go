package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func registeredConsole(t *testing.T) *console {
	t.Helper()
	c := fixture(t)
	c.cfg.Rules = []exits.Rule{{Match: "example.org", Via: "default", Port: 443}}
	var err error
	c.clients, c.devices, err = loadClients(c.path, c.cfg, nil, nil, "192.168.1.5:18784", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := c.startStats(ctx)
	t.Cleanup(func() { stop(); done() })
	return c
}
func TestRulesOnlySettings(t *testing.T) {
	c := registeredConsole(t)
	on := true
	q := clientChange{Action: "create", Label: "Device", LocalGroups: &on, RulesOnly: []string{"default"}}
	if _, err := c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	q.Action, q.ID, q.Serial = "edit", "Device", 1
	for _, ids := range [][]string{{"unknown"}, {"default", "default"}} {
		q.RulesOnly = ids
		if _, err := c.manageClient(q); err == nil {
			t.Fatal(ids)
		}
	}
	q.RulesOnly = nil
	if _, err := c.manageClient(q); err != nil || len(c.clients.records[q.ID].profile().rulesOnly) != 1 {
		t.Fatal("legacy edit", err)
	}
	q.Serial++
	q.RulesOnly = []string{}
	if _, err := c.manageClient(q); err != nil || len(c.clients.records[q.ID].RulesOnly) != 0 {
		t.Fatal("clear", err)
	}
}

func TestRegistration(t *testing.T) {
	c := registeredConsole(t)
	create := clientChange{Action: "create", Label: "Mac", Source: "192.168.1.22", Checks: []string{"example.org:443"}}
	result, err := c.manageClient(create)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.manageClient(create); err == nil {
		t.Fatal("duplicate")
	}
	code := result.(map[string]any)["code"].(string)
	key := filepath.Join(t.TempDir(), "key")
	if err = device.Generate(key, false); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(key, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pair := func(token, ip string) int {
		req := httptest.NewRequest("POST", "/v1/pair", strings.NewReader(token))
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		w := httptest.NewRecorder()
		c.pairClient(w, req, c.clients.primary, ip)
		return w.Code
	}
	token := strings.Split(code, ".")[3]
	if pair(token, "192.168.1.21") != 403 || pair(strings.Repeat("x", 32), create.Source) != 403 || pair(token, create.Source) != 204 || pair(token, create.Source) == 204 {
		t.Fatal("one-time pairing")
	}
	data, _ := c.clientList()
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), "certificate") || !data[0].Paired {
		t.Fatal("public state")
	}
	edit := clientChange{Action: "edit", ID: "Mac", Serial: 2, Label: "Рабочий Mac", Public: true}
	if _, err = c.manageClient(edit); err != nil {
		t.Fatal(err)
	}
	if _, err = c.manageClient(edit); err == nil {
		t.Fatal("stale update")
	}
	b, devs, err := loadClients(c.path, c.cfg, nil, nil, c.clients.primary, false)
	if err != nil || len(devs) != 1 || b.records["Mac"].Label != edit.Label || devs[0].PublicTCP != "default" {
		t.Fatal(err, devs)
	}
	c.cfg.Rules = append(c.cfg.Rules, exits.Rule{Device: "Mac", Match: "10.0.0.1", Private: true, Via: "default"})
	g, _ := devs[0].effective(c.cfg).selectGrant("10.0.0.1:443", "Browser")
	if g.Private {
		t.Fatal("private permission")
	}
	if _, err = c.manageClient(clientChange{Action: "delete", ID: "Mac", Serial: 3}); err == nil {
		t.Fatal("orphan rule")
	}
	for i, action := range []string{"invite", "block", "unblock", "delete"} {
		if action == "delete" {
			c.cfg.Rules = c.cfg.Rules[:1]
		}
		if _, err = c.manageClient(clientChange{Action: action, ID: "Mac", Serial: uint64(3 + i)}); err != nil {
			t.Fatal(err)
		}
		if action == "block" && (!c.clients.records["Mac"].Blocked || len(c.clients.invites) != 0) {
			t.Fatal("block")
		}
	}
	if len(c.devices) != 0 {
		t.Fatal(c.devices)
	}
}
func TestExpiredInvitation(t *testing.T) {
	c := registeredConsole(t)
	_, err := c.manageClient(clientChange{Action: "create", Label: "Laptop"})
	if err != nil {
		t.Fatal(err)
	}
	b := c.clients
	cfg, err := device.ServerTLS(filepath.Join(filepath.Dir(c.path), "clients.pem"))
	if err != nil {
		t.Fatal(err)
	}
	client := c.clientTLS(cfg, b.primary)
	hello := &tls.ClientHelloInfo{ServerName: device.PairName}
	if _, err = client.GetConfigForClient(hello); err != nil {
		t.Fatal(err)
	}
	b.invites["Laptop"] = invitation{until: time.Now().Add(-time.Minute)}
	if _, err = client.GetConfigForClient(hello); err == nil {
		t.Fatal("expired invitation")
	}
}
func TestClientTotals(t *testing.T) {
	c := registeredConsole(t)
	_, err := c.manageClient(clientChange{Action: "create", Label: "Laptop"})
	if err != nil {
		t.Fatal(err)
	}
	c.history.totals["Laptop"] = deviceTotals{}
	for i := 0; i < 325; i++ {
		e := c.history.begin("example.org:443", "default", "test", "")
		e.Source = "Laptop"
		e.Down = 2
		c.history.finish(e, nil)
	}
	c.checkpoint()
	fresh := &console{clients: c.clients}
	ctx, cancel := context.WithCancel(context.Background())
	finish := fresh.startStats(ctx)
	cancel()
	finish()
	rows, _ := fresh.clientList()
	if len(rows) != 1 || rows[0].Total != 325 || rows[0].Down != 650 || rows[0].Online {
		t.Fatal(rows)
	}
}

func TestNewPublicDeviceHasWorkingQueueWithoutExampleRule(t *testing.T) {
	c := registeredConsole(t)
	c.cfg.Rules = nil
	enabled := true
	result, err := c.manageClient(clientChange{Action: "create", Label: "Phone", TUN: &enabled, Public: true})
	if err != nil {
		t.Fatal(err)
	}
	r := c.clients.records["Phone"]
	if r.Settings == nil || r.Settings.Scope != "full" || r.Private || r.External || len(r.Checks) != 0 {
		t.Fatal("unexpected first-client permissions")
	}
	token := strings.Split(result.(map[string]any)["code"].(string), ".")[3]
	key := filepath.Join(t.TempDir(), "identity")
	if err = device.Generate(key, false); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(key, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/v1/pair", strings.NewReader(token))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	w := httptest.NewRecorder()
	c.pairClient(w, req, c.clients.primary, "192.168.1.22")
	if w.Code != 204 {
		t.Fatalf("pair status %d", w.Code)
	}
	_, profiles, err := loadClients(c.path, c.cfg, nil, nil, c.clients.primary, false)
	if err != nil || len(profiles) != 1 || profiles[0].pending || profiles[0].PublicTCP != "default" {
		t.Fatalf("reloading paired device: %v", err)
	}
}
