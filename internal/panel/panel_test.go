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
	b, err := newBridge(host, roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/panel/api/state" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Origin") != "" {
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
	call("GET", "/v1/session", session, host, origin, 404)
	b.until = time.Now().Add(-time.Second)
	call("GET", "/api/state", session, host, origin, 401)
}
