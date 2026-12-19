package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/peerroute"
)

func TestAuthorization(t *testing.T) {
	f, err := os.Open("../../internal/exits/testdata/legacy-vpn.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := exits.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	p := policy{id: "amnezia", peer: cfg.Exits["amnezia"].Peer, cfg: cfg}
	for _, tc := range []struct {
		id, parent, peer string
		wifi, allow      bool
	}{
		{"amnezia", "direct", p.peer, true, true}, {"amnezia", "sota", p.peer, false, true},
		{"ngate", "direct", p.peer, false, false}, {"amnezia", "sota", p.peer, true, false},
		{"amnezia", "ngate", p.peer, false, false}, {"amnezia", "direct", "192.0.2.1", false, false},
	} {
		err := p.authorize(peerroute.Request{ID: tc.id, Parent: tc.parent, Peer: tc.peer, WiFiOnly: tc.wifi})
		if (err == nil) != tc.allow {
			t.Fatal(tc, err)
		}
	}
}

func TestLease(t *testing.T) {
	peer := "192.0.2.10"
	p := policy{peer: peer, marker: filepath.Join(t.TempDir(), "owner")}
	direct := exits.Link{Device: "wifi", Physical: true, Gateway: "192.168.10.1"}
	vpn := exits.Link{Device: "tun9"}
	var calls []string
	var rule, route string
	var conflict, broken bool
	p.run = func(a ...string) (string, error) {
		cmd := strings.Join(a, " ")
		calls = append(calls, cmd)
		switch {
		case a[0] == "rule" && a[1] == "show":
			if conflict {
				return "8751: from all lookup 200", nil
			}
			return rule, nil
		case a[0] == "rule" && a[1] == "add":
			if cmd != "rule add pref 8751 iif lo to 192.0.2.10/32 uidrange 0-0 ipproto udp lookup 51875 protocol 243" {
				t.Fatal(cmd)
			}
			rule = cmd
		case a[0] == "rule" && a[1] == "del":
			if strings.Replace(cmd, "del", "add", 1) != rule {
				t.Fatal(cmd)
			}
			rule = ""
		case a[1] == "show":
			return route, nil
		case a[1] == "replace":
			route = cmd
		case a[1] == "get":
			if broken {
				return "", errors.New("mock")
			}
			return route, nil
		case a[1] == "flush":
			if cmd != "route flush table 51875 proto 243 exact 192.0.2.10/32" {
				t.Fatal(cmd)
			}
			route = ""
		}
		return "", nil
	}
	conflict = true
	if p.install(direct) == nil || len(calls) != 1 {
		t.Fatal(calls)
	}
	conflict = false
	if err := p.install(direct); err != nil || !strings.Contains(route, "via 192.168.10.1 dev wifi") {
		t.Fatal(calls, err)
	}
	n := len(calls)
	if err := p.install(direct); err != nil || len(calls) != n+1 {
		t.Fatal("unnecessary reinstall", calls)
	}
	broken = true
	if p.install(vpn) == nil || !strings.Contains(route, "dev wifi") {
		t.Fatal("rollback", route)
	}
	broken = false
	if err := p.install(vpn); err != nil || !strings.Contains(route, "dev tun9") || strings.Contains(route, "via ") {
		t.Fatal(calls)
	}
	stopped := policy{peer: peer, marker: p.marker, run: p.run}
	if err := stopped.cleanup(); err != nil || rule != "" || route != "" {
		t.Fatal(err, calls)
	}
	n = len(calls)
	if stopped.cleanup() != nil || len(calls) != n {
		t.Fatal("touched unowned state")
	}
}
