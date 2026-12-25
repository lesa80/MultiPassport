package device

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestMixedOrder(t *testing.T) {
	for _, tc := range []struct {
		name          string
		pos           int
		last, localOK bool
		status        int
		want          string
		success       bool
	}{
		{"local win", 1, false, true, 200, "local", true},
		{"local to server", 1, false, false, 200, "local after:r", true},
		{"server win", 2, true, true, 200, "before:r", true},
		{"server to local", 2, true, true, 502, "before:r local", true},
		{"middle", 2, false, false, 502, "before:r local after:r", true},
		{"all failed", 2, true, false, 502, "before:r local", false},
		{"denied", 2, true, true, 403, "before:r", false},
		{"changed", 2, true, true, 409, "before:r", false},
		{"busy", 2, true, true, 429, "before:r", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var steps []string
			add := func(step string) { mu.Lock(); defer mu.Unlock(); steps = append(steps, step) }
			proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				stage := r.Header.Get(StageHeader)
				add(stage)
				if stage == "before:r" && tc.status != 200 {
					w.Header().Set(StageHeader, "exhausted")
					http.Error(w, "test", tc.status)
					return
				}
				data, _ := json.Marshal(Decision{Target: r.Host, App: "demo", Revision: "binding", Flow: r.Header.Get("X-Mp-Flow"), Exit: "vpn", Remote: "192.0.2.1:443"})
				w.Header().Set("X-MP-Decision", base64.RawURLEncoding.EncodeToString(data))
				w.WriteHeader(200)
			}))
			defer proxy.Close()
			c := Client{TLS: proxy.Client().Transport.(*http.Transport).TLSClientConfig, Endpoint: proxy.Listener.Addr().String()}
			c.DialLocal = func(ctx context.Context, d Decision, private bool, kind string) (net.Conn, Decision, error) {
				add("local")
				if private || kind != "wifi" || d.Target != "wiki.example:443" || d.Exit != "local" {
					t.Error(d, private, kind)
				}
				if !tc.localOK {
					return nil, d, errors.New("unavailable")
				}
				one, two := net.Pipe()
				two.Close()
				return one, d, nil
			}
			s := Session{Revision: "binding", RulesRevision: "r", Targets: []Target{{Address: "wiki.example:443", DirectStep: &DirectStep{Position: tc.pos, Interface: "wifi"}, DirectLast: tc.last}}}
			if !s.HasLocalRules() {
				t.Fatal("missing scoped TUN routes")
			}
			conn, _, err := c.OpenSelected(context.Background(), s, "", "wiki.example:443", "demo", "tcp4")
			if conn != nil {
				conn.Close()
			}
			mu.Lock()
			defer mu.Unlock()
			if (err == nil) != tc.success || strings.Join(steps, " ") != tc.want {
				t.Fatalf("%v, %v", steps, err)
			}
		})
	}
}
