package main

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"multipassport.local/v2/internal/device"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type outsideListener struct{ net.Listener }
type outsideConn struct{ net.Conn }

func (outsideConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("203.0.113.27"), Port: 34567}
}
func (l outsideListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return outsideConn{conn}, nil
}

// Use genuine TLS 1.3, paired client keys and HTTP handlers. Only the source
// address is simulated to keep the test independent of outside connectivity.
func TestExternalMTLS(t *testing.T) {
	c := registeredConsole(t)
	b := c.clients
	q := clientChange{Action: "create", Label: "Laptop", Source: "192.168.1.25"}
	if _, err := c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	serverKey := filepath.Join(filepath.Dir(c.path), "clients.pem")
	pub, err := device.Public(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	peer := filepath.Join(dir, "server.crt")
	if err = os.WriteFile(peer, pub, 0600); err != nil {
		t.Fatal(err)
	}
	clientKey := filepath.Join(dir, "identity.pem")
	if err = device.Generate(clientKey, false); err != nil {
		t.Fatal(err)
	}
	tc, err := device.TLS(clientKey, peer, false)
	if err != nil {
		t.Fatal(err)
	}
	r := b.records[q.Label]
	r.Certificate = tc.Certificates[0].Certificate[0]
	b.records[r.ID] = r
	config, err := device.ServerTLS(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := tls.NewListener(&remoteListener{Listener: outsideListener{ln}}, c.clientTLS(config, b.primary))
	server := &http.Server{Handler: c.clientHandler(b.primary), ErrorLog: log.New(io.Discard, "", 0), ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(ctx, incomingConn{}, conn)
	}}
	go server.Serve(listener)
	defer server.Close()
	if err = os.WriteFile(filepath.Join(dir, "endpoint"), []byte(b.primary), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := device.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	client.Endpoint = ln.Addr().String()
	check := func(want bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		sess, e := client.Session(ctx)
		if (e == nil) != want || want && !sess.External {
			t.Fatalf("session success=%v expected=%v, err=%v", e == nil, want, e)
		}
	}
	panel := func(want int) {
		t.Helper()
		tr := &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true}
		req, _ := http.NewRequest("GET", "https://"+client.Endpoint+"/v1/panel/api/state", nil)
		req.Host = device.ServerName
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("panel %d expected %d", resp.StatusCode, want)
		}
	}
	check(false)
	allow := true
	q.Action = "edit"
	q.Serial = r.Serial
	q.ID = r.ID
	if _, err := c.updateInfo(serverInfo{Name: "Home", External: "203.0.113.9:9999"}); err != nil {
		t.Fatal(err)
	}
	q.External = &allow
	if _, err = c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	check(true)
	if device.ServerLabel(dir) != "Home" {
		t.Fatal("missing name on existing registration")
	}
	if _, err = c.updateInfo(serverInfo{Name: "Работа", External: "203.0.113.21:10001"}); err != nil {
		t.Fatal(err)
	}
	check(true)
	saved, err := os.ReadFile(filepath.Join(dir, "server.json"))
	if err != nil || !strings.Contains(string(saved), "203.0.113.21:10001") || !strings.Contains(string(saved), b.primary) || device.ServerLabel(dir) != "Работа" {
		t.Fatal("profile did not refresh via mTLS")
	}
	panel(403)
	if !b.records[q.ID].accepts(q.Source) || b.records[q.ID].accepts("192.168.1.42") {
		t.Fatal("LAN source restriction lost")
	}
	q.Serial++
	q.ExternalPanel = &allow
	if _, err = c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	panel(200)
	other := filepath.Join(dir, "other.pem")
	if err = device.Generate(other, false); err != nil {
		t.Fatal(err)
	}
	client.TLS, err = device.TLS(other, peer, false)
	if err != nil {
		t.Fatal(err)
	}
	check(false)
	client.TLS = tc
	q.Serial++
	allow = false
	if _, err = c.manageClient(q); err != nil {
		t.Fatal(err)
	}
	check(false)
	if b.records[q.ID].ExternalPanel {
		t.Fatal("panel permission left on")
	}
}

func TestFailedLoginLimit(t *testing.T) {
	var lim loginLimiter
	now := time.Now()
	for i := 0; i < 20; i++ {
		w, ok := lim.reserve("a", now)
		if !ok {
			t.Fatal(i)
		}
		conn := remoteConn{limiter: &lim, window: w}
		conn.finish(i < 12)
		conn.finish(false)
	}
	if _, ok := lim.reserve("a", now); ok {
		t.Fatal("no limit")
	}
	if _, ok := lim.reserve("b", now); !ok {
		t.Fatal("unrelated address blocked")
	}
	if _, ok := lim.reserve("a", now.Add(time.Minute)); !ok {
		t.Fatal("no reset")
	}
}
