//go:build windows && wintun

package main

import (
	"context"
	"encoding/json"
	"multipassport.local/v2/internal/device"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--tun-worker" {
		if worker(os.Args[2:]) != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// Only an isolated Windows runner opts in. Never install a default route.
func TestWindowsTunnel(t *testing.T) {
	if os.Getenv("MP_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires disposable Windows runner")
	}
	if _, e := net.InterfaceByName("MultiPassport"); e == nil {
		t.Fatal("preexisting interface")
	}
	s := profile()
	s.TUN = true
	s.Settings = &device.ClientSettings{Scope: "scoped"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/session" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(s)
	}))
	defer srv.Close()
	c := device.Client{Mode: "scoped", Endpoint: srv.Listener.Addr().String(), TLS: srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	tun, e := new(flowBudget).openTunnel(ctx, t.TempDir(), &upstream{c, s}, mode{scope: "scoped"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = net.InterfaceByName("MultiPassport"); e != nil {
		t.Fatal(e)
	}
	if e = tun.probe(); e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case <-tun.done:
	case <-time.After(5 * time.Second):
		t.Fatal("packet stack still active")
	}
	for i := 0; i < 80; i++ {
		if _, e = net.InterfaceByName("MultiPassport"); e != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("adapter still active")
}
