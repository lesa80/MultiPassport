package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"multipassport.local/v2/internal/exits"
)

func TestPublicDefaultsKeepGrants(t *testing.T) {
	c := exits.Config{Routing: &exits.Routing{DefaultGroups: []string{"default", "secondary", "external"}}, Rules: []exits.Rule{{Match: "test.example.org", Port: 443, Via: "corporate"}}}
	p := enrollment{Device: "Mac", PublicTCP: "old"}
	e := p.effective(c)
	g, ok := e.selectGrant("www.example.org:443", "curl")
	if !ok || !g.fallback || g.Via != "default" || !slices.Equal(g.FallbackGroups, []string{"secondary", "external"}) {
		t.Fatal(g)
	}
	g, ok = e.selectGrant("test.example.org:443", "curl")
	if !ok || g.fallback || g.Via != "corporate" || len(g.FallbackGroups) != 0 {
		t.Fatal(g)
	}
	for _, addr := range []string{"test.example.org:80", "10.0.0.1:443"} {
		if _, ok := e.selectGrant(addr, "curl"); ok {
			t.Fatal(addr)
		}
	}
	p.PublicTCP = ""
	if _, ok := p.effective(c).selectGrant("www.example.org:80", "curl"); ok {
		t.Fatal("unexpected public access")
	}
}

func TestSafeOpening(t *testing.T) {
	for _, msg := range []string{"POST / HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\ndata", "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n", "SSH-2.0", "\x16\x03\x01\x01\x00\x01", "HEAD / HTTP/1.1\r\n"} {
		r := bufio.NewReaderSize(bytes.NewBufferString(msg), maxOpening)
		if opening(r) != nil {
			t.Fatal(msg)
		}
		if got, _ := io.ReadAll(r); string(got) != msg {
			t.Fatal("lost bytes")
		}
	}
	for _, method := range []string{"GET", "HEAD"} {
		request := method + " / HTTP/1.1\r\nHost: a\r\n\r\n"
		r := bufio.NewReaderSize(bytes.NewBufferString(request+"POST /"), maxOpening)
		if string(opening(r)) != request {
			t.Fatal(method)
		}
	}
}

func TestSilentHTTPThenReply(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")
	reply := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	for _, silent := range []bool{true, false} {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			if _, err := io.CopyN(io.Discard, b, int64(len(req))); err != nil {
				return
			}
			if !silent {
				io.WriteString(b, reply)
			} else {
				io.Copy(io.Discard, b)
			}
		}()
		r, err := awaitOpening(context.Background(), a, a, req, 100*time.Millisecond)
		if silent && err == nil {
			t.Fatal("accepted silent socket")
		}
		if !silent {
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(r)
			if string(got) != reply {
				t.Fatal("lost response")
			}
		}
		a.Close()
	}
}

func TestReplayClientHello(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(4 * time.Second))
	b.SetDeadline(time.Now().Add(4 * time.Second))
	// Use the test server's trusted root and verify its loopback identity.
	client := tls.Client(a, &tls.Config{ServerName: "127.0.0.1", RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	done := make(chan error, 1)
	go func() { done <- client.Handshake() }()
	fromClient := bufio.NewReaderSize(b, maxOpening)
	hello := bytes.Clone(opening(fromClient))
	if len(hello) == 0 {
		t.Fatal("no ClientHello")
	}
	fromClient.Discard(len(hello))
	x, y := net.Pipe()
	go func() { defer y.Close(); io.Copy(io.Discard, y) }()
	if _, err := awaitOpening(context.Background(), x, x, hello, 100*time.Millisecond); err == nil {
		t.Fatal("silent TLS")
	}
	x.Close()
	upstream, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	response, err := awaitOpening(context.Background(), upstream, upstream, hello, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(upstream, fromClient)
	go io.Copy(b, response)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestWebHandshakeScope(t *testing.T) {
	for _, web := range []bool{true, false} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(time.Second))
		b.SetDeadline(time.Now().Add(time.Second))
		protos := []string{"custom"}
		if web {
			protos = []string{"h2", "http/1.1"}
		}
		c := tls.Client(a, &tls.Config{ServerName: "test.example.org", NextProtos: protos})
		go c.Handshake()
		data := opening(bufio.NewReaderSize(b, maxOpening))
		if len(data) == 0 || browserHTTPS(b, data, "test.example.org", "443") != web || browserHTTPS(b, data, "other.example.org", "443") || browserHTTPS(b, data, "test.example.org", "8443") {
			t.Fatal(web)
		}
		a.Close()
		b.Close()
	}
}

func TestHeadSite(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" || r.RequestURI != "/" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error(r.Method, r.RequestURI)
		}
		http.Redirect(w, r, "/never", http.StatusFound)
	}))
	defer srv.Close()
	if err := headSite(context.Background(), srv.Listener.Addr().String(), srv.Client().Transport); err != nil {
		t.Fatal(err)
	}
	silent := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer silent.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := headSite(ctx, silent.Listener.Addr().String(), silent.Client().Transport); err == nil {
		t.Fatal("accepted silent HTTPS")
	}
}

func TestWebProbeTarget(t *testing.T) {
	r := exits.Result{Remote: "1.1.1.1:443", Device: "eth0"}
	if !r.CanProbeHTTPS("test.example.org") || r.CanProbeHTTPS("invalid/host") {
		t.Fatal(r)
	}
	for _, remote := range []string{"127.0.0.1:443", "10.0.0.1:443", "1.1.1.1:22", "example.org:443"} {
		r.Remote = remote
		if r.CanProbeHTTPS("test.example.org") {
			t.Fatal(remote)
		}
	}
}
