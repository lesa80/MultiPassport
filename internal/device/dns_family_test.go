package device

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestFamilyCacheScope(t *testing.T) {
	const host = "only.example"
	s := Session{PublicTCP: true, DNSFamily: true, Revision: "one", RulesRevision: "rules", Groups: []Group{{ID: "wifi"}, {ID: "vpn"}}, DefaultQueue: []string{"wifi", "vpn"}, QueueGroups: []string{"wifi", "vpn"}}
	c := &FamilyCache{}
	c.remember(host, s, groupSelection{}, time.Now())
	if !c.NoA(host, s, "") || c.NoA("sub."+host, s, "") || c.NoA("v6.somewhere.example", s, "") {
		t.Fatal("not scoped to exact name")
	}
	m := Client{DNSCache: c}
	if _, _, err := m.OpenSelected(context.Background(), s, "", host+":443", "Android", "tcp4"); !errors.Is(err, errIPv6Only) {
		t.Fatal("cached synthetic address should fail immediately")
	}
	if c.noA(host, s, func() (groupSelection, error) { return groupSelection{Queue: []string{"vpn", "wifi"}}, nil }) {
		t.Fatal("reordered queue")
	}
	if c.noA(host, s, func() (groupSelection, error) { return groupSelection{Disabled: []string{"vpn"}}, nil }) {
		t.Fatal("disabled group")
	}
	next := s
	next.RulesRevision = "new"
	if c.NoA(host, next, "") {
		t.Fatal("new rules")
	}
	next = s
	next.Settings = &ClientSettings{IPv6: true}
	if c.NoA(host, next, "") {
		t.Fatal("IPv6 enabled")
	}
	c.remember(host, s, groupSelection{}, time.Now().Add(-2*time.Minute))
	if c.NoA(host, s, "") {
		t.Fatal("expired")
	}
	for _, rule := range []Target{{Address: "*.example:443"}, {Address: ":0", App: "a", LocalInterface: "auto"}} {
		s.Targets = []Target{rule}
		c.remember(host, s, groupSelection{}, time.Now())
		if c.NoA(host, s, "") {
			t.Fatal("explicit or direct target")
		}
	}
}
