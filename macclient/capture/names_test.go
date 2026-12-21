package main

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/macclient/capture/packet"
)

func TestMap(t *testing.T) {
	s := device.Session{Targets: []device.Target{{Address: "*.openai.com:443"}, {Address: "chatgpt.com:443"}}}
	m := packet.NewNames(s, false)
	if m.Allowed("openai.com") || m.Allowed("notopenai.com") || m.Allowed("chatgpt.com.evil.org") || m.Allowed("10.1.0.1") {
		t.Fatal("suffix escaped scope")
	}
	if _, ok := m.Destination("198.18.0.2:443"); ok {
		t.Fatal("unexpected virtual IP")
	}
	a, ok := m.Assign("api.openai.com")
	if !ok || !m.Pool.Contains(a) {
		t.Fatal(a)
	}
	b, _ := m.Assign("auth.api.openai.com")
	if a == b {
		t.Fatal("alias")
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if x, _ := m.Assign("api.openai.com"); x != a {
				t.Error("lost address")
			}
			if target, ok := m.Destination(a.String() + ":443"); !ok || target != "api.openai.com:443" {
				t.Error(target)
			}
		}()
	}
	wg.Wait()
	f := packet.NewNames(s, true)
	if !f.Allowed("other.net") || f.Allowed("desktop.local") {
		t.Fatal("full DNS scope")
	}
	if addr, ok := f.Destination("1.1.1.1:8888"); !ok || addr != "1.1.1.1:8888" {
		t.Fatal(addr)
	}
	for _, bad := range []string{"1.1.1.1:8888", "127.0.0.1:22", "198.18.0.2:22", "198.18.255.255:22", "[::1]:443"} {
		if _, ok := m.Destination(bad); ok {
			t.Fatal(bad)
		}
	}
	if _, ok := f.Destination(netip.MustParseAddrPort("10.0.1.1:22").String()); ok {
		t.Fatal("private")
	}
}

func TestPrivateMediaNeedsPermissionAndExplicitIP(t *testing.T) {
	s := device.Session{Targets: []device.Target{{Address: "*.example.org:0"}, {Address: "10.10.20.10:10000", Primary: "corp", Protocol: "udp"}}}
	addr := "10.10.20.10:10000"
	m := packet.NewNames(s, true)
	if _, ok := m.Destination(addr); ok {
		t.Fatal("private permission missing")
	}
	s.AllowPrivate = true
	m.Replace(s)
	if _, ok := m.Destination(addr); !ok {
		t.Fatal("explicit private IP dropped")
	}
	if _, ok := m.Destination("10.10.20.11:10000"); ok {
		t.Fatal("unrelated private IP")
	}
	if _, ok := packet.NewNames(s, false).Destination(addr); ok {
		t.Fatal("scoped mode expanded")
	}
	if _, ok := s.LocalRule(addr, "Chrome", "udp4", nil); ok {
		t.Fatal("corporate rule bypassed")
	}
}

func TestTripAfterTwoFailures(t *testing.T) {
	var w monitor
	down := errors.New("offline")
	if w.update(down) || w.update(nil) || w.update(down) || !w.update(down) {
		t.Fatal("rollback condition")
	}
}
func TestReplayHello(t *testing.T) {
	l, r := net.Pipe()
	defer l.Close()
	defer r.Close()
	go func() { _ = tls.Client(l, &tls.Config{ServerName: "api.openai.com"}).Handshake() }()
	name, replay := packet.InspectHello(r)
	if name != "api.openai.com" {
		t.Fatal(name)
	}
	r.SetDeadline(time.Now().Add(time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(replay, hdr[:]); err != nil || hdr[0] != 22 {
		t.Fatal("lost ClientHello")
	}
}

func TestLiveAppRuleKeepsScopedDNS(t *testing.T) {
	s := device.Session{Revision: "fixed", PublicTCP: true, RulesRevision: "1", Targets: []device.Target{{Address: "example.org:443"}}}
	h := packet.Handler{Names: packet.NewNames(s, false), Emit: func(v any) { t.Fatalf("unexpected DNS change: %v", v) }}
	next := s
	next.RulesRevision = "2"
	next.Targets = append(next.Targets, device.Target{Address: ":0", App: "Install", Primary: "vpn"})
	refreshRules(&h, &s, next)
	if h.Names.Matches("outside.example") || !h.Names.Matches("example.org") {
		t.Fatal("app rule changed DNS coverage")
	}
	rule, _ := h.Names.Policy().LocalRule("outside.example:443", "Install", "tcp4", nil)
	if rule.Primary != "vpn" {
		t.Fatal("app route not refreshed", rule)
	}
}

func TestLiveRules(t *testing.T) {
	s := device.Session{Revision: "fixed", RulesRevision: "1", Targets: []device.Target{{Address: "chatgpt.com:443"}, {Address: "old.example.org:443"}}}
	var updates [][]string
	h := packet.Handler{Names: packet.NewNames(s, false), Emit: func(v any) { updates = append(updates, v.(map[string]any)["dnsSuffixes"].([]string)) }}
	ip, _ := h.Names.Assign("chatgpt.com")
	retired, _ := h.Names.Assign("old.example.org")
	next := device.Session{Revision: s.Revision, RulesRevision: "2", Targets: []device.Target{{Address: "chatgpt.com:443"}, {Address: "new.example.org:0"}, {Address: "10.0.0.0/8:0"}}}
	refreshRules(&h, &s, next)
	next.RulesRevision = "3"
	refreshRules(&h, &s, next)
	if len(updates) != 1 || len(updates[0]) != 3 || updates[0][1] != "new.example.org" || updates[0][2] != packet.ProbeSuffix {
		t.Fatal(updates)
	}
	if got, ok := h.Names.Assign("chatgpt.com"); !ok || got != ip {
		t.Fatal("changed IP")
	}
	if got, ok := h.Names.Assign("new.example.org"); !ok || got == retired {
		t.Fatal("bad new mapping")
	}
	if _, ok := h.Names.Destination(retired.String() + ":443"); ok {
		t.Fatal("stale destination")
	}
}

func TestLiveDeviceRoute(t *testing.T) {
	s := device.Session{Revision: "binding", RulesRevision: "1", Targets: []device.Target{{Address: "media.example.org:0", Primary: "vpn"}}}
	var signals []bool
	h := packet.Handler{Names: packet.NewNames(s, true), Emit: func(v any) { signals = append(signals, v.(map[string]any)["localRules"].(bool)) }}
	addr, _ := h.Names.Assign("media.example.org")
	next := s
	next.RulesRevision = "2"
	next.Targets = []device.Target{{Address: "media.example.org:10000", Protocol: "udp", LocalInterface: "auto"}, s.Targets[0]}
	refreshRules(&h, &s, next)
	if ip, _ := h.Names.Assign("media.example.org"); ip != addr {
		t.Fatal("lost DNS mapping")
	}
	if _, direct := h.Names.Policy().LocalRule("media.example.org:10000", "Browser", "udp4", nil); !direct {
		t.Fatal("new route missing")
	}
	next.RulesRevision = "3"
	next.Targets = next.Targets[1:]
	refreshRules(&h, &s, next)
	if len(signals) != 2 || !signals[0] || signals[1] || s.Revision != "binding" {
		t.Fatal(signals)
	}
}

func TestInitialLocalRoutes(t *testing.T) {
	var p plan
	local := device.Session{Targets: []device.Target{{Address: "media.example.org:0", LocalInterface: "auto"}}}
	for _, s := range []device.Session{local, {}, local} {
		if err := p.setRouting(s, ""); err != nil {
			t.Fatal(err)
		}
		if p.LocalRules != s.HasLocalRules() || p.GroupRouting {
			t.Fatalf("unexpected routing flags: %+v", p)
		}
	}
}
