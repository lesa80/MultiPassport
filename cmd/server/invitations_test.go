package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"multipassport.local/v2/internal/device"
)

func TestInvitationSources(t *testing.T) {
	const local = "192.168.1.25"
	const remote = "203.0.113.27"
	const externalAddress = "203.0.113.10:9999"
	for _, mode := range []string{"local", "external", "both", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			c := registeredConsole(t)
			b := c.clients
			outside, only := mode != "local", mode == "external"
			want := b.primary
			q := clientChange{Action: "create", Label: "Phone", External: &outside, ExternalOnly: &only}
			if !only {
				q.Source = local
			}
			if mode == "both" || only {
				addr := externalAddress
				if _, err := c.updateInfo(serverInfo{Name: "Home", External: addr}); err != nil {
					t.Fatal(err)
				}
				if only {
					want = addr
				} else {
					want += "\n" + addr
				}
			}
			if mode == "legacy" {
				q.External = nil
			}
			result, err := c.manageClient(q)
			if err != nil {
				t.Fatal(err)
			}
			code := result.(map[string]any)["code"].(string)
			if got, err := device.InvitationAddresses(code); err != nil || got != want {
				t.Fatalf("addresses %q, %v", got, err)
			}
			r := b.records["Phone"]
			if mode == "legacy" {
				r.External = true
				b.records[r.ID] = r
			}
			if r.accepts(local) == only || r.accepts(remote) != outside || r.accepts("192.168.1.26") {
				t.Fatal("session permissions")
			}
			base, err := device.ServerTLS(filepath.Join(filepath.Dir(c.path), "clients.pem"))
			if err != nil {
				t.Fatal(err)
			}
			hello := &tls.ClientHelloInfo{Conn: outsideConn{}, ServerName: device.PairName}
			gateway := c.clientTLS(base, b.primary)
			_, err = gateway.GetConfigForClient(hello)
			allowRemote := mode == "both" || only
			if (err == nil) != allowRemote {
				t.Fatalf("TLS permission: %v", err)
			}
			key := filepath.Join(t.TempDir(), "client")
			if err := device.Generate(key, false); err != nil {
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
			pair := func(ip string) int {
				req := httptest.NewRequest("POST", "/v1/pair", strings.NewReader(strings.Split(code, ".")[3]))
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
				w := httptest.NewRecorder()
				c.pairClient(w, req, b.primary, ip)
				return w.Code
			}
			if !allowRemote && pair(remote) != 403 || only && pair(local) != 403 || pair("192.168.1.26") != 403 {
				t.Fatal("wrong source accepted")
			}
			ip := local
			if allowRemote {
				ip = remote
			}
			if pair(ip) != 204 || pair(ip) == 204 {
				t.Fatal("one time pairing")
			}
			if _, err = gateway.GetConfigForClient(hello); err == nil {
				t.Fatal("pairing remained open")
			}
			res, err := c.manageClient(clientChange{Action: "invite", ID: r.ID, Serial: b.records[r.ID].Serial})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := device.InvitationAddresses(res.(map[string]any)["code"].(string)); err != nil || got != want {
				t.Fatal("reissue changed addresses")
			}
		})
	}
}
func TestInvalidInvitationAddress(t *testing.T) {
	c := registeredConsole(t)
	yes := true
	for _, addr := range []string{"", "192.168.1.99:9999", "203.0.113.10", "203.0.113.10:9999\n203.0.113.11:9999", "127.0.0.1:9999"} {
		if _, err := c.manageClient(clientChange{Action: "create", Label: "Phone", External: &yes, ExternalOnly: &yes, ExternalAddress: &addr}); err == nil || len(c.clients.invites) != 0 || len(c.clients.records) != 0 {
			t.Fatal("bad address persisted")
		}
	}
}
