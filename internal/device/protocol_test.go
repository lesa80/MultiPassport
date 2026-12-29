package device

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOwner(t *testing.T) {
	in := "p1\ncFirefox\nnA->C\np2\ncChrome\nnA->B\n"
	name, pid := owner(in, "A->B")
	missing, _ := owner(in, "A->D")
	ambiguous, _ := owner(in+"p4\ncWrong\nnA->B", "A->B")
	if name != "Chrome" || pid != 2 || missing != "" || ambiguous != "" {
		t.Fatal("wrong owner")
	}
}
func TestAddress(t *testing.T) {
	for _, bad := range []string{"a:1", "root@example.org:443", "example.org:01", "x.com:0", "127.0.0.1:443", "a.net:443\r\nX-Evil: b", "x.com:65536", "[::1]:443"} {
		if _, err := Address(bad); err == nil {
			t.Fatal(bad)
		}
	}
}
func TestMTLS(t *testing.T) {
	root := t.TempDir()
	key := func(name string, server bool) string {
		path := filepath.Join(root, name)
		if err := Generate(path, server); err != nil {
			t.Fatal(err)
		}
		if Generate(path, server) == nil {
			t.Fatal("replaced identity")
		}
		cert, err := Public(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path+".crt", cert, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b, x := key("server", true), key("client", false), key("unknown", false)
	conf := func(local, peer string, server bool) *tls.Config {
		c, err := TLS(local, peer+".crt", server)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", conf(a, b, true))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	signed := &AppIdentity{Team: "DEV1234567", Code: "suite.helper", Application: "suite"}
	reports := make(chan LocalReport, 4)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v1/local-flows" {
			var batch []LocalReport
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&batch); err != nil {
				t.Error(err)
				return
			}
			for _, data := range batch {
				reports <- data
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == "GET" {
			if r.UserAgent() == "MultiPassport/"+Version+" check" {
				w.Header().Set(ServerInfoHeader, base64.RawURLEncoding.EncodeToString([]byte("{\"name\":\"Changed\"}")))
			}
			io.WriteString(w, `{"revision":"r1","targets":[{"address":"example.org:443"}]}`)
			return
		}
		if r.Host == "only.example:443" || r.Host == "timeout.example:443" {
			if r.Header.Get("X-MP-DNS-Family") != "ipv4" {
				t.Error("missing family request")
			}
			if r.Host == "only.example:443" {
				w.Header().Set("X-MP-DNS-Family", "ipv6-only")
			}
			http.Error(w, "failed", 502)
			return
		}
		conn, rw, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer conn.Close()
		d := Decision{Flow: r.Header.Get("X-MP-Flow"), App: "client", Revision: "r1", Remote: "192.0.2.1:443", Exit: "direct", Target: r.Host}
		if network := r.Header.Get("X-MP-Network"); network != "" {
			got, err := ParseAppIdentity(r.Header.Get(IdentityHeader))
			if err != nil || got == nil || *got != *signed {
				t.Error("lost signed identity")
				return
			}
			if network != "udp6" || r.Header.Get("X-MP-Version") != "2" || r.Host != "[2001:db8::1]:443" {
				t.Error("bad v2 request")
				return
			}
			echo, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
			if err != nil {
				t.Error(err)
				return
			}
			defer echo.Close()
			socket, err := net.DialUDP("udp6", nil, echo.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Error(err)
				return
			}
			defer socket.Close()
			d.Network = network
			d.Groups = []string{"vpn"}
			d.Remote = socket.RemoteAddr().String()
			payload, _ := json.Marshal(d)
			fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nX-MP-Decision: %s\r\n\r\n", base64.RawURLEncoding.EncodeToString(payload))
			rw.Flush()
			go func() {
				buf := make([]byte, 100)
				echo.SetDeadline(time.Now().Add(2 * time.Second))
				n, addr, err := echo.ReadFromUDP(buf)
				if err == nil {
					echo.WriteToUDP(buf[:n], addr)
				}
			}()
			RelayPackets(conn, rw.Reader, socket, nil)
			return
		}
		if r.Header.Get(IdentityHeader) != "" {
			t.Error("sent identity without server support")
		}
		j, _ := json.Marshal(d)
		fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nX-MP-Decision: %s\r\n\r\nfirst\n", base64.RawURLEncoding.EncodeToString(j))
		rw.Flush()
	})}
	go srv.Serve(ln)
	defer srv.Close()
	t.Run("path probes are authenticated and read-only", func(t *testing.T) {
		dir := t.TempDir()
		const local, remote = "192.168.1.10:8080", "203.0.113.11:9999"
		info, _ := json.Marshal(ServerInfo{Name: "Primary", Addresses: []string{local, remote}})
		mustRead := func(path string) []byte {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		files := map[string][]byte{"endpoint": []byte(remote), "server.json": info, "identity.pem": mustRead(b), "server.crt": mustRead(a + ".crt")}
		for path, data := range files {
			if err := os.WriteFile(filepath.Join(dir, path), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		wrongKey := conf(x, a, false)
		block, err := aes.NewCipher(make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		vault := testVault{gcm}
		sealed, err := vault.Seal(files["identity.pem"])
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "identity.sealed"), sealed, 0600); err != nil {
			t.Fatal(err)
		}
		files["identity.sealed"] = sealed
		for _, store := range []KeyStore{nil, vault} {
			answers := ProbePaths(context.Background(), dir, store, nil, func(c *Client) error {
				if c.Endpoint == remote {
					c.TLS = wrongKey
				}
				c.Endpoint = ln.Addr().String()
				return nil
			})["original"]
			if len(answers) != 2 || !answers[local] || answers[remote] {
				t.Fatal(answers)
			}
		}
		for path, data := range files {
			if string(mustRead(filepath.Join(dir, path))) != string(data) {
				t.Fatal("probe changed " + path)
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, other := range []*tls.Config{conf(x, a, false), conf(b, x, false)} {
		c := Client{Endpoint: ln.Addr().String(), TLS: other}
		if _, err = c.Session(ctx); err == nil {
			t.Fatal("unknown peer accepted")
		}
	}
	c := Client{Endpoint: ln.Addr().String(), TLS: conf(b, a, false)}
	mobile := c
	mobile.DNSCache = &FamilyCache{}
	policy := Session{Revision: "r1", DNSFamily: true, PublicTCP: true}
	for _, host := range []string{"only.example", "timeout.example"} {
		if _, _, e := mobile.OpenSelected(ctx, policy, "", host+":443", "client", "tcp4"); e == nil || mobile.DNSCache.NoA(host, policy, "") != (host == "only.example") {
			t.Errorf("unexpected family result for %s", host)
		}
	}
	// Device traffic stays on this pipe. The mTLS listener receives only
	// startup and final metadata, with byte counts in client perspective.
	left, right := net.Pipe()
	defer right.Close()
	left.SetDeadline(time.Now().Add(time.Second))
	var localFlows GroupFlows
	var direct DirectTraffic
	localFlows.TrackDirect(&direct)
	measured := localFlows.reports.track(c.WithIdentity(signed), Decision{Target: "example.org:443", App: "Browser", Network: "tcp4", Interface: "en3"}, left, nil)
	go func() { io.ReadFull(right, make([]byte, 3)); right.Write([]byte("pong")) }()
	if _, e := measured.Write([]byte("ask")); e != nil {
		t.Fatal(e)
	}
	if _, e := io.ReadFull(measured, make([]byte, 4)); e != nil {
		t.Fatal(e)
	}
	measured.Close()
	if direct.Up.Load() != 3 || direct.Down.Load() != 4 {
		t.Fatal("wrong direct traffic")
	}
	var id string
	for i := 0; i < 2; i++ {
		select {
		case report := <-reports:
			if report.Identity == nil || *report.Identity != *signed || report.Ended != (i == 1) || len(report.ID) != 32 {
				t.Fatal(report)
			}
			if i == 1 && (id != report.ID || report.Up != 3 || report.Down != 4) {
				t.Fatal(report)
			}
			id = report.ID
		case <-ctx.Done():
			t.Fatal("local report missing")
		}
	}
	s, err := c.Session(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if conn, _, err := c.Open(ctx, "r2", "example.org:443", "client"); err == nil {
		conn.Close()
		t.Fatal("revision mismatch")
	}
	legacy, _, err := c.WithIdentity(signed).OpenSelected(ctx, s, "", "example.org:443", "client", "tcp4")
	if err != nil {
		t.Fatal(err)
	}
	legacy.Close()
	s.AppIdentities = true
	s.Groups = []Group{{ID: "vpn"}}
	flows := GroupFlows{Dir: root}
	peer, app := net.Pipe()
	defer peer.Close()
	defer app.Close()
	flow, _, err := flows.Open(ctx, c.WithIdentity(signed), s, "[2001:db8::1]:443", "client", "udp6", peer)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	datagrams := flow.Remote
	datagrams.SetDeadline(time.Now().Add(2 * time.Second))
	if err = WritePacket(datagrams, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	if n, err := ReadPacket(datagrams, buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatal("UDP6 over mTLS", n, err)
	}
	if err := os.WriteFile(filepath.Join(root, "group-switches.json"), []byte(`{"r1":{"disabled":["vpn"],"changes":{"vpn":"new"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	app.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := app.Read(buf); err != io.EOF {
		t.Fatal("UDP peer still open", err)
	}
	if _, err := ReadPacket(datagrams, buf); err == nil {
		t.Fatal("UDP association still open")
	}
	conn, _, err := c.Open(ctx, s.Revision, "example.org:443", "client")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if line, _ := bufio.NewReader(conn).ReadString('\n'); line != "first\n" {
		t.Fatal(line)
	}
}

func TestExplicitQueueOnlyProfile(t *testing.T) {
	for _, tt := range []struct {
		raw string
		ok  bool
	}{
		{`{"revision":"a","publicTCP":true,"rulesRevision":"r","targets":[]}`, true},
		{`{"revision":"a","publicTCP":true,"rulesRevision":"r"}`, false},
		{`{"revision":"a","publicTCP":true,"rulesRevision":"r","targets":null}`, false},
		{`{"revision":"a","rulesRevision":"r","targets":[]}`, false},
		{`{"revision":"a","publicTCP":true,"targets":[]}`, false},
	} {
		var s Session
		if err := json.Unmarshal([]byte(tt.raw), &s); err != nil || s.validProfile() != tt.ok {
			t.Error(tt.raw, err)
		}
	}
}
