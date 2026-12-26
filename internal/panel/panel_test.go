package panel

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestOneTimePanel(t *testing.T) {
	const host = "127.0.0.1:18552"
	expected := "/api/state"
	b, err := newBridge(host, roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/panel"+expected || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Origin") != "" {
			t.Fatal("forwarded browser secrets")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	ticket := b.ticket
	call := func(method, path, key, domain, origin string, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Host = domain
		r.Header.Set("Cookie", "abc")
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	const origin = "http://" + host
	call("GET", "/api/state", ticket, host, origin, 401)
	call("POST", "/api/login", ticket, "bad.test", origin, 403)
	call("POST", "/api/login", ticket, host, "http://bad.test", 403)
	session := call("POST", "/api/login", ticket, host, origin, 200)
	if ticket == session || session == "" {
		t.Fatal("ticket reuse")
	}
	call("POST", "/api/login", ticket, host, origin, 401)
	call("GET", "/api/state", ticket, host, origin, 401)
	call("GET", "/api/state", session, host, origin, 200)
	call("POST", "/api/vpn", session, host, "", 403)
	for _, path := range []string{"/api/route-options", "/api/setup", "/api/queue-preview", "/api/route-confirm", "/api/dns-binding", "/api/managed-vpn"} {
		expected = path
		method, wrong := "POST", "GET"
		if path == "/api/route-options" {
			method, wrong = wrong, method
		}
		call(method, path, "", host, origin, 401)
		call(method, path, session, host, "http://wrong.test", 403)
		call(wrong, path, session, host, origin, 404)
		call(method, path, session, host, origin, 200)
	}
	expected = "/api/state"
	call("GET", "/v1/session", session, host, origin, 404)
	b.until = time.Now().Add(-time.Second)
	call("GET", "/api/state", session, host, origin, 401)
}
