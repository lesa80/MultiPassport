package device

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDeviceQueue(t *testing.T) {
	s := Session{Revision: "mac", RulesRevision: "rev", Groups: []Group{{ID: "corp"}, {ID: "net"}, {ID: "vpn"}}, DefaultQueue: []string{"net", "vpn"}, Targets: []Target{{Address: "wiki.example.org:443", Primary: "corp"}, {Address: "public.example.org:443"}}}
	if s.queueHeader(groupSelection{}) != "" {
		t.Fatal("inherited order must not override server")
	}
	custom := groupSelection{Queue: []string{"vpn", "missing", "corp", "net", "vpn"}}
	if got := s.queueHeader(custom); got != "rev:2,1" {
		t.Fatal(got)
	}
	expanded := s
	expanded.QueueGroups = []string{"corp", "net", "vpn"}
	if expanded.queueHeader(custom) != "rev:2,0,1" || !slices.Equal(expanded.order(groupSelection{}), s.DefaultQueue) {
		t.Fatal("permission changed inherited order")
	}
	expanded.QueueGroups = []string{}
	expanded.DefaultQueue = nil
	if expanded.queueHeader(custom) != "rev:-" {
		t.Fatal("empty permission treated as legacy")
	}
	if _, err := expanded.ClientQueue("rev:0"); err == nil {
		t.Fatal("forbidden group")
	}
	ids, err := s.ClientQueue("rev:2,1")
	if err != nil || !slices.Equal(ids, []string{"vpn", "net"}) {
		t.Fatal(ids, err)
	}
	for _, raw := range []string{"old:1", "rev:0", "rev:1,1", "rev:3", "rev:", "rev:-,1", "rev:+1", "rev:01"} {
		if _, err := s.ClientQueue(raw); err == nil {
			t.Fatal(raw)
		}
	}
	for _, queue := range [][]string{{}, {"removed"}} {
		if got := s.queueHeader(groupSelection{Queue: queue}); got != "rev:-" {
			t.Fatal(got)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "group-switches.json"), []byte(`{"mac":{"queue":["vpn"],"disabled":["vpn"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	scoped, check, err := s.HealthCheck(dir)
	if err != nil || !scoped || check("example.net:443") || check("public.example.org:443") || !check("wiki.example.org:443") {
		t.Fatal("health checks do not respect empty queue", err)
	}
}

func TestGroupLocalSelection(t *testing.T) {
	s := Session{Revision: "binding", RulesRevision: "rules", Groups: []Group{{ID: "net"}, {ID: "vpn"}}, Targets: []Target{
		{Address: "except.example.test:443", Primary: "net"},
		{Address: "example.test:443", Primary: "vpn"},
		{Address: "*.example.test:0", Primary: "vpn", Protocol: "tcp"},
		{Address: "*.test:0", Primary: "net"},
		{Address: "10.2.0.0/16:0", Primary: "vpn", App: "Browser"},
		{Address: "shared.example:443"},
	}}
	dir := t.TempDir()
	path := filepath.Join(dir, "group-switches.json")
	set := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if off, err := s.Disabled(dir); err != nil || len(off) != 0 {
		t.Fatal(off, err)
	}
	set(`{"another":["net"],"binding":["vpn","deleted"]}`)
	off, err := s.Disabled(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		target, app, net string
		want             bool
	}{
		{"example.test:443", "Browser", "tcp4", true},
		{"a.b.example.test:8080", "Browser", "tcp6", true},
		{"except.example.test:443", "Browser", "tcp4", false},
		{"x.example.test:443", "Browser", "udp4", false},
		{"example.test:80", "Browser", "tcp4", false},
		{"other.test:443", "Browser", "tcp4", false},
		{"notexample.test:443", "Browser", "tcp4", false},
		{"10.2.2.1:443", "Browser", "udp4", true},
		{"10.2.2.1:443", "Other", "tcp4", false},
		{"shared.example:443", "Browser", "tcp4", false},
	} {
		if _, got := s.LocalRule(tt.target, tt.app, tt.net, off); got != tt.want {
			t.Error(tt)
		}
	}
	if raw := s.skips(off); raw != "rules:1" {
		t.Fatal(raw)
	}
	for _, v := range []string{"old:1", "rules:2", "rules:0,0", "rules:-1", "rules:"} {
		if _, err := s.Exclusions(v); err == nil {
			t.Error(v)
		}
	}
	set("{}")
	if off, err := s.Disabled(dir); err != nil || len(off) != 0 {
		t.Fatal(off, err)
	}
	set("{")
	if _, err := s.Disabled(dir); err == nil {
		t.Fatal("corrupt switch state accepted")
	}
	s.Groups = nil
	if off, err := s.Disabled(dir); err != nil || len(off) != 0 {
		t.Fatal(off, err)
	}
}
