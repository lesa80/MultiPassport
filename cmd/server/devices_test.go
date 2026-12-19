package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
)

func TestGroupDependencies(t *testing.T) {
	f := remoteFlow{Decision: device.Decision{Network: "tcp4", Groups: []string{"primary", "reserve", "last"}}, grant: grant{Via: "primary", FallbackGroups: []string{"reserve", "last"}}}
	if !slices.Equal(f.dependencies("primary"), []string{"primary"}) {
		t.Fatal("unused reserve")
	}
	if !slices.Equal(f.dependencies("reserve"), []string{"primary", "reserve"}) {
		t.Fatal("missing fallback or original primary")
	}
	f.grant.inheritQueue = true
	if !f.grant.excludeGroups(map[string]bool{"primary": true}) || !slices.Equal(f.dependencies("reserve"), f.Groups) {
		t.Fatal("provisional CONNECT on shared queue")
	}
	f.Network = "udp6"
	if !slices.Equal(f.dependencies("reserve"), []string{"primary", "reserve"}) {
		t.Fatal("UDP should track only through selected group")
	}
}

func TestRestrictedDevice(t *testing.T) {
	cfg := exits.Config{Exits: map[string]exits.Exit{"direct": {Type: "physical"}}}
	p := enrollment{Listen: "192.168.10.1:18784", Source: "192.168.10.2", Device: "Mac", Grants: []grant{{Target: device.Target{Address: "example.org:443", Rule: "test"}, Via: "direct"}}}
	if err := p.validate(cfg); err != nil {
		t.Fatal(err)
	}
	g := gateway{server: server{&console{cfg: cfg}}, profile: p}
	g.profile.Grants = append(g.profile.Grants, grant{
		Target: device.Target{Address: "signed.example.org:443", AppMatch: &device.AppMatch{Kind: "application", Team: "DEV1234567", ID: "suite"}},
		App:    "Suite", Via: "direct",
	})
	for _, tc := range []struct {
		method, target, field, value string
		code                         int
	}{
		{"CONNECT", "outside.example.org:443", device.IdentityHeader, base64.RawURLEncoding.EncodeToString([]byte(`{"team":"DEV1234567","code":"cli","application":"suite"}`)), 403},
		{"CONNECT", "outside.example.org:443", device.IdentityHeader, "bad", 400},
		// With zero connection slots a matching request reaches admission
		// control (429). A missing or different signer must fail earlier.
		{"CONNECT", "signed.example.org:443", device.IdentityHeader, base64.RawURLEncoding.EncodeToString([]byte(`{"team":"DEV1234567","code":"cli","application":"suite"}`)), 429},
		{"CONNECT", "signed.example.org:443", device.IdentityHeader, base64.RawURLEncoding.EncodeToString([]byte(`{"team":"XYZ1234567","code":"cli","application":"suite"}`)), 403},
		{"CONNECT", "signed.example.org:443", "", "", 403},
		{"GET", "/v1/session", "", "", 200}, {"GET", "/api/state", "", "", 400}, {"CONNECT", "example.org:443", "X-MP-Via", "direct", 400}, {"CONNECT", "example.org:443", "X-MP-Revision", "old", 409}, {"CONNECT", "localhost:22", "", "", 403}, {"CONNECT", "example.org:443", "X-MP-Device", "Admin", 400},
	} {
		r := httptest.NewRequest(tc.method, tc.target, nil)
		r.RemoteAddr = p.Source + ":12345"
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}
		r.Header.Set("X-MP-Version", "1")
		r.Header.Set("X-MP-App", "TWFj")
		r.Header.Set("X-MP-Flow", strings.Repeat("a", 32))
		r.Header.Set("X-MP-Revision", g.session(cfg).Revision)
		if tc.field != "" {
			r.Header.Set(tc.field, tc.value)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%v: %d %s", tc, w.Code, w.Body.String())
		}
		r.RemoteAddr = "192.168.1.7:9999"
		w = httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("wrong source IP accepted")
		}
	}
}

func TestSuffixGrant(t *testing.T) {
	p := enrollment{PublicTCP: "default", Grants: []grant{
		{Target: device.Target{Address: "*.chatgpt.com:443"}, Via: "external"},
		{Target: device.Target{Address: "app.example.org:443"}, Via: "internal", App: "Browser"},
	}}
	for target, via := range map[string]string{
		"x.y.chatgpt.com:443": "external", "chatgpt.com:443": "default",
		"evilchatgpt.com:443": "default", "chatgpt.com.evil.net:443": "default",
		"app.example.org:443": "", "x.chatgpt.com:80": "", "*.chatgpt.com:443": "",
		"x..chatgpt.com:443": "", "x.chatgpt.com.:443": "", "10.0.1.1:22": "",
		"1.1.1.1:8443": "default", "app.example.org:80": "",
	} {
		g, ok := p.selectGrant(target, "unknown")
		if ok != (via != "") || g.Via != via {
			t.Errorf("%s: %+v", target, g)
		}
	}
	p.PublicTCP = ""
	if _, ok := p.selectGrant("chatgpt.com:443", "Browser"); ok {
		t.Fatal("mask included apex")
	}
}

func TestDeviceSpecificity(t *testing.T) {
	cfg := exits.Config{Rules: []exits.Rule{
		{Match: "x.test", Via: "shared"},
		{Device: "Mac", Match: "*.test", Via: "mac"},
		{Device: "Mac", Match: "xyz.test", Port: 443, Via: "port"},
		{Device: "Mac", Match: "xyz.test", App: "Chrome", Via: "app"},
		{Device: "Mac", Match: "xyz.test", App: "Chrome", Port: 8080, Via: "both"},
	}}
	e := enrollment{Device: "Mac"}.effective(cfg)
	for _, tc := range []struct{ target, app, want string }{
		{"x.test:443", "Chrome", "mac"}, {"xyz.test:443", "Chrome", "app"}, {"xyz.test:8080", "Chrome", "both"},
		{"xyz.test:443", "Firefox", "port"}, {"xyz.test:8080", "Firefox", "mac"},
	} {
		if got, ok := e.selectGrant(tc.target, tc.app); !ok || got.Via != tc.want {
			t.Error(tc, got)
		}
	}
}

func TestAppRoutingAndLocalSwitches(t *testing.T) {
	settings := device.ClientSettings{Scope: "full", UDP: "all", IPv6: true}
	p := enrollment{Device: "Mac", managed: true, localGroups: true, allowPrivate: true, PublicTCP: "default", settings: &settings}
	cfg := exits.Config{
		Groups: map[string][]string{"default": {"lan"}, "vpn": {"vpn"}, "corp": {"corp"}},
		Rules: []exits.Rule{
			{Device: "Mac", App: "Browser", Via: "vpn"},
			{Device: "Mac", App: "Browser", Port: 443, Protocol: "udp", Via: "auto"},
			{App: "Browser", Via: "default"},
			{Match: "*.corp.example", Via: "corp", Port: 443},
			{Match: "mail.example.org", Via: "corp", App: "Mail"},
			{Device: "Mac", Match: "*.org", App: "Install", Via: "vpn"},
			{Device: "Mac", Match: "download.example.org", Via: "default"},
		},
	}
	check := func(addr, app, network, via string, local bool) {
		t.Helper()
		policy := p.effective(cfg)
		g, ok := policy.selectNetwork(addr, app, network)
		s := (&gateway{profile: p}).session(cfg)
		target, bypass := s.LocalRule(addr, app, network, []string{"vpn"})
		if ok != (via != "") || g.Via != via || bypass != local || ok && !g.fallback && target.Address != g.Address {
			t.Fatalf("%s %s %s: grant %+v, local %+v %v", addr, app, network, g, target, bypass)
		}
		if g.AppOnly() && (g.Private || g.fallback || policy.protected(addr)) {
			t.Fatalf("app rule expanded permissions or used fallback: %+v", g)
		}
	}
	check("public.example:443", "Browser", "tcp4", "vpn", true)
	check("public.example:443", "browser", "tcp4", "default", false)
	check("public.example:443", "Browser", "udp4", "default", false)
	check("[2001:db8::1]:443", "Browser", "tcp6", "vpn", true)
	check("1.1.1.1:53", "Browser", "udp4", "vpn", true)
	check("10.1.2.3:443", "Browser", "tcp4", "", false)
	check("mail.example.org:443", "Browser", "tcp4", "", false)
	check("wiki.corp.example:443", "Browser", "tcp4", "corp", false)
	check("wiki.corp.example:80", "Browser", "tcp4", "", false)
	check("download.example.org:443", "Install", "tcp4", "vpn", true)
	check("download.example.org:443", "Browser", "tcp4", "default", false)
	settings.UDP = "rules"
	check("public.example:443", "Browser", "udp4", "", false)
	p.PublicTCP = ""
	check("public.example:443", "Browser", "tcp4", "", false)
	check("wiki.corp.example:443", "Browser", "tcp4", "corp", false)
}

func TestProtocolGrants(t *testing.T) {
	cfg := exits.Config{Rules: []exits.Rule{
		{Match: "*.example.org", Via: "vpn"},
		{Match: "*.example.org", Protocol: "udp", Via: "wifi", Port: 443, FallbackGroups: []string{"vpn"}},
		{Match: "only.example.net", Protocol: "tcp", Via: "corp"},
		{Match: "2001:db8::/48", Protocol: "udp", Via: "vpn"},
	}}
	s := device.ClientSettings{Scope: "full"}
	policy := enrollment{Device: "Mac", PublicTCP: "default", settings: &s}.effective(cfg)
	expect := func(target, network, want string) {
		t.Helper()
		g, ok := policy.selectNetwork(target, "Safari", network)
		if ok != (want != "") || g.Via != want {
			t.Fatal(target, network, g)
		}
	}
	expect("x.example.org:443", "udp4", "")
	expect("x.example.org:443", "tcp6", "")
	expect("x.example.org:443", "tcp4", "vpn")
	s.UDP = "rules"
	expect("x.example.org:443", "udp4", "wifi")
	expect("x.example.org:444", "udp4", "vpn")
	expect("other.net:443", "udp4", "")
	s.UDP = "all"
	expect("other.net:443", "udp4", "default")
	expect("10.0.0.2:443", "udp4", "")
	expect("only.example.net:443", "udp4", "")
	s.IPv6 = true
	expect("[2001:db8::5]:3456", "udp6", "vpn")
	expect("[2001:db8::5]:3456", "udp4", "")
	expect("[2001:db8::5]:3456", "tcp6", "")
	expect("[fd00::2]:443", "tcp6", "")
	expect("x.example.org:443", "tcp6", "vpn")
	expect("x.example.org:443", "udp6", "wifi")
	expect("x.example.org:443", "bad", "")
}

func TestSharedQueueKeepsDeviceRestrictions(t *testing.T) {
	cfg := exits.Config{
		Routing: &exits.Routing{DefaultGroups: []string{"secondary", "default"}},
		Rules: []exits.Rule{
			{Device: "Mac", Match: "test.example.org", App: "Browser", Port: 443, Via: "auto", Private: true},
			{Match: "other.example.org", Via: "auto"},
		},
	}
	settings := device.ClientSettings{Scope: "full", UDP: "rules"}
	policy := registration{ID: "Mac", Settings: &settings}.profile().effective(cfg)
	for _, target := range []string{"test.example.org:443", "other.example.org:443"} {
		g, ok := policy.selectNetwork(target, "Browser", "udp4")
		if !ok || g.Private || g.fallback || !g.inheritQueue || g.Via != "secondary" || len(g.FallbackGroups) != 1 || g.FallbackGroups[0] != "default" {
			t.Fatal(target, g)
		}
	}
	for _, target := range []string{"test.example.org:443", "unmatched.example.org:443"} {
		if _, ok := policy.selectGrant(target, "Other"); ok {
			t.Fatal("unexpected access", target)
		}
	}
	settings.UDP = ""
	if _, ok := policy.selectNetwork("test.example.org:443", "Browser", "udp4"); ok {
		t.Fatal("rule enabled disabled UDP")
	}
}

func TestPrivateAccessRequiresDeviceRightAndMatchingRule(t *testing.T) {
	cfg := exits.Config{Rules: []exits.Rule{
		{Match: "10.6.0.42", Port: 9001, Via: "lan"},
		{Match: "172.16.0.0/12", Device: "Mac", Via: "auto"},
		{Match: "fd01::/32", Via: "lan"},
		{Match: "*.example.org", Via: "auto"},
		{Match: "office.example.org", Device: "Mac", Via: "office"},
		{Match: "old.example.net", Device: "Mac", Via: "office", Private: true},
		{Match: "disabled.example.net", Via: "office", Disabled: true},
	}}
	for _, allowed := range []bool{false, true} {
		r := registration{ID: "Mac", Private: allowed, Public: "default",
			Settings: &device.ClientSettings{Scope: "full", IPv6: true, UDP: "all"}}
		p := r.profile().effective(cfg)
		for _, tc := range []struct{ addr, network, via string }{
			{"10.6.0.42:9001", "tcp4", "lan"},
			{"172.16.1.2:443", "udp4", "default"},
			{"[fd01::42]:443", "tcp6", "lan"},
			{"docs.example.org:443", "udp6", "default"},
			{"office.example.org:443", "tcp4", "office"},
			{"old.example.net:443", "tcp4", "office"},
		} {
			g, ok := p.selectNetwork(tc.addr, "Browser", tc.network)
			if !ok || g.fallback || g.Private != allowed || g.Via != tc.via {
				t.Fatalf("private=%v, %v: %+v", allowed, tc, g)
			}
		}
		for _, addr := range []string{"unknown.example.net:443", "disabled.example.net:443"} {
			if g, ok := p.selectGrant(addr, "Browser"); !ok || !g.fallback || g.Private {
				t.Fatalf("unexpected fallback permissions: %+v", g)
			}
		}
		for _, addr := range []string{"10.6.0.42:22", "192.168.1.1:443"} {
			if _, ok := p.selectGrant(addr, "Browser"); ok {
				t.Fatal("unmatched private destination", addr)
			}
		}
	}
}

func TestDeviceSharedQueue(t *testing.T) {
	cfg := exits.Config{Groups: map[string][]string{"direct": {"wifi"}, "vpn": {"tun"}, "corp": {"office"}},
		Routing: &exits.Routing{DefaultGroups: []string{"direct", "vpn"}},
		Rules:   []exits.Rule{{Match: "wiki.example.org", Via: "corp", FallbackGroups: []string{"direct"}}, {Match: "site.example.org", Via: "auto"}}}
	g := gateway{profile: registration{ID: "Mac", Public: "direct", LocalGroups: true}.profile()}
	s := g.session(cfg)
	if !slices.Equal(s.DefaultQueue, []string{"direct", "vpn"}) {
		t.Fatal(s)
	}
	p := g.profile.effective(cfg)
	for _, addr := range []string{"site.example.org:443", "other.example.net:443"} {
		grant, ok := p.selectGrant(addr, "Chrome")
		if !ok {
			t.Fatal(addr)
		}
		for _, bad := range []string{"old:1", s.RulesRevision + ":3", s.RulesRevision + ":-"} {
			if _, _, err := grant.applyPreferences(s, bad, ""); err == nil {
				t.Fatal("invalid or empty queue accepted", bad)
			}
		}
		promoted := grant
		if _, _, err := g.applyQueue(&promoted, cfg, s.RulesRevision+":0,1", ""); err != nil || promoted.Via != "corp" || !slices.Equal(promoted.FallbackGroups, []string{"direct"}) {
			t.Fatal("rule group unavailable for shared traffic", promoted, err)
		}
		order, _, err := grant.applyPreferences(s, s.RulesRevision+":2,1", s.RulesRevision+":2")
		if err != nil || !slices.Equal(order, []string{"vpn", "direct"}) || grant.Via != "direct" || len(grant.FallbackGroups) != 0 {
			t.Fatal(order, grant, err)
		}
		if _, _, err := grant.applyPreferences(s, s.RulesRevision+":2", s.RulesRevision+":2"); err == nil {
			t.Fatal("disabled group leaked into route")
		}
		original, _ := p.selectGrant(addr, "Chrome")
		if original.Via != "direct" || original.FallbackGroups[0] != "vpn" {
			t.Fatal("server order mutated")
		}
	}
	wiki, _ := p.selectGrant("wiki.example.org:443", "Chrome")
	order, _, err := wiki.applyPreferences(s, s.RulesRevision+":-", "")
	if err != nil || !slices.Equal(order, []string{"corp", "direct"}) {
		t.Fatal("rules-only group lost", order, err)
	}
	g.profile.rulesOnly = []string{"corp", "direct"}
	locked := g.session(cfg)
	if !slices.Equal(locked.QueueGroups, []string{"vpn"}) || !slices.Equal(locked.DefaultQueue, []string{"vpn"}) || s.RulesRevision == locked.RulesRevision || s.Revision != locked.Revision {
		t.Fatal(locked)
	}
	for _, addr := range []string{"site.example.org:443", "other.example.net:443"} {
		for _, bad := range []string{s.RulesRevision + ":0", locked.RulesRevision + ":0", locked.RulesRevision + ":1,2"} {
			target, _ := p.selectGrant(addr, "Chrome")
			if _, _, err := g.applyQueue(&target, cfg, bad, ""); err == nil {
				t.Fatal("forbidden group accepted", bad)
			}
		}
		target, _ := p.selectGrant(addr, "Chrome")
		if _, _, err := g.applyQueue(&target, cfg, "", ""); err != nil || target.Via != "vpn" || len(target.FallbackGroups) != 0 {
			t.Fatal("inherited order", target, err)
		}
	}
	if _, _, err := g.applyQueue(&wiki, cfg, locked.RulesRevision+":2", ""); err != nil || wiki.Via != "corp" {
		t.Fatal("explicit rule changed", wiki, err)
	}
	g.profile.rulesOnly = []string{"direct", "vpn"}
	restricted := g.session(cfg)
	if len(restricted.DefaultQueue) != 0 || !slices.Equal(restricted.QueueGroups, []string{"corp"}) {
		t.Fatal(restricted)
	}
	target, _ := p.selectGrant("other.example.net:443", "Chrome")
	if _, code, _ := g.applyQueue(&target, cfg, "", ""); code != 403 {
		t.Fatal("empty default accepted")
	}
	if _, _, err := g.applyQueue(&target, cfg, restricted.RulesRevision+":0", ""); err != nil || target.Via != "corp" {
		t.Fatal("valid custom order rejected", err)
	}
	g.profile.localGroups = false
	if _, err := g.session(cfg).ClientQueue(s.RulesRevision + ":2"); err == nil {
		t.Fatal("revoked permission")
	}
}

func TestDeviceGroupSwitches(t *testing.T) {
	cfg := exits.Config{Groups: map[string][]string{"default": {"wifi"}, "corp": {"vpn"}, "other": {"unused"}},
		Routing: &exits.Routing{Names: map[string]string{"corp": "Корпоративная сеть"}, DefaultGroups: []string{"default", "corp"}},
		Rules: []exits.Rule{
			{Match: "*.test", Via: "default"}, {Match: "*.corp.test", Device: "Mac", Via: "corp", FallbackGroups: []string{"default"}},
			{Match: "corp.test", Device: "Mac", Via: "corp"}, {Match: "test.corp.test", Device: "Mac", Via: "auto", App: "Browser", Port: 443},
		}}
	g := gateway{profile: registration{ID: "Mac", Public: "default", Private: true}.profile()}
	old := g.session(cfg)
	if len(old.Groups) != 0 || old.AllowPrivate {
		t.Fatal("must opt in")
	}
	g.profile.localGroups = true
	s := g.session(cfg)
	if len(s.Groups) != 2 || s.Groups[0].Name != "Корпоративная сеть" || s.RulesRevision == old.RulesRevision || s.Revision != old.Revision {
		t.Fatal(s)
	}
	for _, tt := range []struct {
		addr, app string
		want      bool
	}{
		{"corp.test:80", "curl", true}, {"a.b.corp.test:443", "curl", true}, {"sample.test:443", "curl", false},
		{"test.corp.test:443", "Browser", false}, {"test.corp.test:443", "curl", true}, {"test.corp.test:80", "Browser", true},
		{"othercorp.test:443", "Browser", false}, {"example.org:80", "curl", false},
	} {
		_, local := s.LocalRule(tt.addr, tt.app, "tcp4", []string{"corp"})
		if local != tt.want {
			t.Fatal(tt)
		}
	}
	skip, err := s.Exclusions(s.RulesRevision + ":0")
	if err != nil || !skip["corp"] {
		t.Fatal(skip, err)
	}
	for _, bad := range []string{"old:0", s.RulesRevision + ":2", s.RulesRevision + ":-1", s.RulesRevision + ":0,0"} {
		if _, err = s.Exclusions(bad); err == nil {
			t.Fatal(bad)
		}
	}
	policy := g.profile.effective(cfg)
	primary, _ := policy.selectGrant("x.corp.test:443", "curl")
	if primary.excludeGroups(skip) {
		t.Fatal("disabled primary reached server")
	}
	if !primary.excludeGroups(map[string]bool{"default": true}) || len(primary.FallbackGroups) > 0 {
		t.Fatal("disabled reserve")
	}
	for _, addr := range []string{"test.corp.test:443", "example.org:443"} {
		shared, _ := policy.selectGrant(addr, "Browser")
		if !shared.excludeGroups(map[string]bool{"default": true}) || shared.Via != "corp" || len(shared.FallbackGroups) > 0 || shared.excludeGroups(skip) {
			t.Fatal("shared queue", shared)
		}
	}
}

func TestFreshProfileUsesOnlyExplicitPublicQueue(t *testing.T) {
	cfg := exits.Config{Exits: map[string]exits.Exit{"direct": {Type: "physical"}}, Groups: map[string][]string{"default": {"direct"}}}
	e := enrollment{Listen: "192.168.10.1:18784", Device: "Phone", managed: true, tun: true, allowPrivate: true}
	if e.validate(cfg) == nil {
		t.Fatal("no implicit grant")
	}
	e.PublicTCP = "default"
	if err := e.validate(cfg); err != nil {
		t.Fatal(err)
	}
	g := gateway{profile: e}
	s := g.session(cfg)
	if !s.PublicTCP || s.Targets == nil || len(s.Targets) > 0 || s.RulesRevision == "" {
		t.Fatal("incomplete session")
	}
	grant, ok := e.effective(cfg).selectGrant("example.org:443", "test")
	if !ok || grant.Private || !grant.fallback || grant.Via != "default" {
		t.Fatal("invalid fallback")
	}
}
