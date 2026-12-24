package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSystemHTTPSQuery(t *testing.T) {
	for _, tt := range []struct {
		src, dst string
		v6       bool
	}{
		{"198.18.0.1:52285", "198.18.135.47:443", false},
		{"[fd4d:5054:3200::1]:52285", "[fd4d:5054:3200::872f]:443", true},
	} {
		var out bytes.Buffer
		ch := newOwnerChannel(strings.NewReader("{\"id\":87,\"name\":\"stale\"}\n{\"id\":1,\"name\":\"Install\"}\n"), &out)
		app, reason := ch.systemOwner(tt.src, tt.dst, "example.org")
		if app.Name != "Install" || reason != "" {
			t.Fatal(app, reason)
		}
		var q ownerRequest
		if err := json.Unmarshal(out.Bytes(), &q); err != nil || q != (ownerRequest{ID: 1, Port: 52285, Index: 0x872f, V6: tt.v6}) {
			t.Fatal(err, q)
		}
	}
}

func TestSystemHTTPSClosed(t *testing.T) {
	src, dst := "198.18.0.1:52285", "198.18.135.47:443"
	for _, bad := range []string{"", "{}\n", "{\"id\":2,\"name\":\"other\"}\n", "{\"id\":1,\"name\":\"/bin/example\"}\n", "{\"id\":1,\"name\":\"\"}\n"} {
		ch := newOwnerChannel(strings.NewReader(bad), &bytes.Buffer{})
		if app, _ := ch.systemOwner(src, dst, "example.org"); app.Name != "" {
			t.Fatal(app)
		}
	}
	var missing *ownerChannel
	if app, _ := missing.systemOwner(src, dst, "example.org"); app.Name != "" {
		t.Fatal(app)
	}
	for _, bad := range []string{"127.0.0.1:443", "198.18.0.2:443", "198.18.255.255:443", "198.18.135.47:80", "[fd4d:5054:3200::4]:443"} {
		if _, ok := ownerTuple(src, bad); ok {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"198.18.0.1:0", "127.0.0.1:52285", "[::1]:52285"} {
		if _, ok := ownerTuple(bad, dst); ok {
			t.Fatal(bad)
		}
	}
	if !systemDestination("example.org:443", dst) {
		t.Fatal("DNS destination rejected")
	}
	for _, bad := range []string{dst, "example.org:80", "example.org:8443", "1.1.1.1:443", "[2001:db8::1]:443"} {
		if systemDestination(bad, dst) {
			t.Fatal(bad)
		}
	}
}

func TestSystemDownloadScope(t *testing.T) {
	for host, allowed := range map[string]bool{
		"updates.cdn-apple.com":             true,
		"swcdn.apple.com":                   true,
		"swdownload.apple.com":              true,
		"updates.cdn-apple.com.example.org": false,
		"example.org":                       false,
		"":                                  false,
	} {
		ch := newOwnerChannel(strings.NewReader(`{"id":1,"name":"nsurlsessiond"}`), &bytes.Buffer{})
		app, why := ch.systemOwner("198.18.0.1:52285", "198.18.135.47:443", host)
		if allowed && (app.Name != "nsurlsessiond" || why != "") || !allowed && (app.Name != "" || why != "policy") {
			t.Errorf("%q: owner=%q reason=%q", host, app.Name, why)
		}
	}
}
