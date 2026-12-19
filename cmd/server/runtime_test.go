package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"multipassport.local/v2/internal/device"
)

func TestClientSettings(t *testing.T) {
	c := registeredConsole(t)
	for _, id := range []string{"Mac", "Other"} {
		if _, err := c.manageClient(clientChange{Action: "create", Label: id, Checks: []string{"example.org:443"}}); err != nil {
			t.Fatal(err)
		}
	}
	b := c.clients
	old := b.records["Mac"]
	invite := b.invites["Mac"]
	q := clientChange{Action: "settings", ID: old.ID, Serial: old.Serial, Settings: &device.ClientSettings{Scope: "full"}}
	if _, err := c.manageClient(q); err == nil {
		t.Fatal("full without public access")
	}
	q.Settings.Scope = "scoped"
	q.Settings.Resume = true
	if _, err := c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	if _, err := c.manageClient(q); err == nil {
		t.Fatal("stale write")
	}
	row := b.records["Mac"]
	session := (&gateway{profile: row.profile()}).session(c.cfg)
	if session.Settings == nil || *session.Settings != *q.Settings || b.records["Other"].Settings != nil || b.invites["Mac"] != invite || session.Revision != old.profile().revision(c.cfg) {
		t.Fatal("policy leaked or invalidated binding")
	}
	reloaded, _, err := loadClients(c.path, c.cfg, nil, nil, b.primary, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.records["Mac"].Settings; got == nil || *got != *q.Settings {
		t.Fatal("policy lost")
	}
	if _, err = c.manageClient(clientChange{Action: "edit", ID: "Mac", Label: "Mac", Serial: row.Serial}); err != nil {
		t.Fatal(err)
	}
	if got := b.records["Mac"].Settings; got.Scope != "proxy" || !got.Proxy || got.Resume {
		t.Fatal("TUN permission revoked")
	}
}

func TestUDPReportScope(t *testing.T) {
	c := registeredConsole(t)
	r := registration{ID: "Mac", Certificate: []byte{1}, Serial: 2, Checks: []string{"example.org:443", "outside.example.org:443"}, Public: "default", Settings: &device.ClientSettings{Scope: "full", UDP: "rules"}}
	c.clients.records[r.ID] = r
	report := device.Runtime{State: "connected", Scope: "full", UDP: "rules"}
	if _, err := c.storeReport(r, report); err != nil {
		t.Fatal(err)
	}
	q := clientChange{Action: "diagnose", Network: "udp6", ID: r.ID, Serial: r.Serial}
	if _, err := c.manageClient(q); err == nil {
		t.Fatal("UDP6 not enabled")
	}
	q.Network = "udp4"
	if _, err := c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	ticket, err := c.storeReport(r, report)
	if err != nil || !strings.HasPrefix(ticket, "udp4.") {
		t.Fatal(ticket, err)
	}
	report.Ticket = ticket
	for _, addr := range r.Checks {
		report.Results = append(report.Results, device.CheckResult{Network: "udp4", Target: addr, Error: "failed"})
	}
	if _, err = c.storeReport(r, report); err != nil {
		t.Fatal(err)
	}
	got := c.clients.seen[r.ID].Results
	if got[0].Error == "" || got[0].Skipped != "" || got[1].Skipped == "" || got[1].Error != "" {
		t.Fatal(got)
	}
}

func TestDiagnosticsIsolation(t *testing.T) {
	c := registeredConsole(t)
	b := c.clients
	a := registration{ID: "A", Certificate: []byte{1}, Checks: []string{"example.org:443"}, Serial: 2}
	other := registration{ID: "B", Certificate: []byte{2}, Checks: a.Checks, Serial: 3}
	b.records[a.ID] = a
	b.records[other.ID] = other
	queue := func() error {
		_, err := c.manageClient(clientChange{Action: "diagnose", ID: a.ID, Serial: a.Serial})
		return err
	}
	if queue() == nil {
		t.Fatal("missing heartbeat")
	}
	report := device.Runtime{State: "connected", Scope: "full"}
	if _, err := c.storeReport(a, report); err != nil {
		t.Fatal(err)
	}
	if err := queue(); err != nil {
		t.Fatal(err)
	}
	if queue() == nil {
		t.Fatal("duplicate job")
	}
	if token, _ := c.storeReport(other, report); token != "" {
		t.Fatal("ticket leaked")
	}
	token, err := c.storeReport(a, report)
	if err != nil || token == "" {
		t.Fatal("ticket not issued")
	}
	if again, _ := c.storeReport(a, report); again != "" {
		t.Fatal("duplicate delivery")
	}
	rows, _ := c.clientList()
	data, _ := json.Marshal(rows)
	if strings.Contains(string(data), token) {
		t.Fatal("ticket exposed")
	}
	report.Ticket = token
	report.Results = []device.CheckResult{{Target: "wrong.org:443"}}
	if _, err = c.storeReport(a, report); err == nil {
		t.Fatal("wrong address")
	}
	report.Results[0].Target = a.Checks[0]
	if _, err = c.storeReport(other, report); err == nil {
		t.Fatal("wrong device")
	}
	if _, err = c.storeReport(a, report); err != nil {
		t.Fatal(err)
	}
	if _, err = c.storeReport(a, report); err == nil {
		t.Fatal("replay")
	}
	if len(b.seen[a.ID].Results) != 1 || len(b.seen[other.ID].Results) != 0 {
		t.Fatal("results isolation")
	}
	p := b.seen[a.ID]
	p.Checked = 0
	p.Updated = time.Now().Add(-time.Minute).UnixMilli()
	b.seen[a.ID] = p
	if queue() == nil {
		t.Fatal("stale heartbeat")
	}
	a.Certificate = []byte{3}
	if _, err = c.storeReport(a, device.Runtime{State: "connected", Scope: "full"}); err == nil {
		t.Fatal("wrong certificate")
	}
}

func TestTunnelWithoutControlSites(t *testing.T) {
	c := registeredConsole(t)
	enabled := true
	if _, err := c.manageClient(clientChange{Action: "create", Label: "Phone", TUN: &enabled, Public: true}); err != nil {
		t.Fatal(err)
	}
	r := c.clients.records["Phone"]
	if _, err := c.manageClient(clientChange{Action: "settings", ID: r.ID, Serial: r.Serial, Settings: &device.ClientSettings{Scope: "full"}}); err != nil {
		t.Fatal(err)
	}
	b, _, err := loadClients(c.path, c.cfg, nil, nil, c.clients.primary, false)
	if err != nil {
		t.Fatal(err)
	}
	r = b.records["Phone"]
	s := (&gateway{profile: r.profile()}).session(c.cfg)
	if !s.TUNEnabled() || len(s.Checks) != 0 || !s.PublicTCP {
		t.Fatal("missing independent TUN grant")
	}
	enabled = false
	if _, err := c.manageClient(clientChange{Action: "edit", ID: r.ID, Serial: r.Serial, Label: r.ID, TUN: &enabled, Public: true}); err != nil {
		t.Fatal(err)
	}
	updated := c.clients.records["Phone"]
	if updated.tunAllowed() || updated.Revision == r.Revision || updated.Settings.Scope != "proxy" {
		t.Fatal("grant not revoked")
	}
}
