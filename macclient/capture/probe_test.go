package main

import (
	"crypto/tls"
	"encoding/json"
	"multipassport.local/v2/internal/device"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func internalTestServer(t *testing.T, profile device.Session) device.Client {
	t.Helper()
	dir := t.TempDir()
	key := func(n string, server bool) string {
		path := filepath.Join(dir, n)
		if err := device.Generate(path, server); err != nil {
			t.Fatal(err)
		}
		b, err := device.Public(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path+".crt", b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b := key("server", true), key("client", false)
	conf := func(local, remote string, server bool) *tls.Config {
		cfg, err := device.TLS(local, remote+".crt", server)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/session" || len(r.TLS.PeerCertificates) == 0 {
			t.Error("expected authenticated session only")
			http.Error(w, "no", 403)
			return
		}
		json.NewEncoder(w).Encode(profile)
	}))
	srv.TLS = conf(a, b, true)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return device.Client{Endpoint: srv.Listener.Addr().String(), TLS: conf(b, a, false)}
}
