package main

import (
	"multipassport.local/v2/internal/exits"
	"strings"
	"testing"
)

func TestPolicy(t *testing.T) {
	var calls []string
	p := policy{owned: map[string]bool{}, run: func(args ...string) (string, error) { calls = append(calls, strings.Join(args, " ")); return "", nil }}
	l := exits.Link{Device: "wlan", Gateway: "192.168.1.1"}
	if err := p.update(l, []string{"203.0.113.1", "203.0.113.2"}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 5 || !strings.HasPrefix(calls[4], "rule add ") {
		t.Fatal(calls)
	}
	l.Device = "eth0"
	if err := p.update(l, []string{"203.0.113.2"}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 7 || !strings.Contains(calls[5], "dev eth0") || !strings.HasSuffix(calls[6], "203.0.113.1/32") {
		t.Fatal(calls)
	}
	p.stop()
	if len(p.owned) != 0 || !strings.HasPrefix(calls[7], "rule del ") || !strings.HasSuffix(calls[8], "203.0.113.2/32") {
		t.Fatal(calls)
	}
}
