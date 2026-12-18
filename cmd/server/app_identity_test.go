package main

import (
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
	"testing"
)

func TestSignedRouting(t *testing.T) {
	const team = "DEV1234567"
	p := enrollment{Device: "Mac", PublicTCP: "default", managed: true, localGroups: true, settings: &device.ClientSettings{Scope: "full", UDP: "all"}}
	r := func(kind, id, via string) exits.Rule {
		return exits.Rule{App: "Same label", AppMatch: &device.AppMatch{Kind: kind, Team: team, ID: id}, Via: via}
	}
	cfg := exits.Config{Groups: map[string][]string{"vpn": {"one"}}, Rules: []exits.Rule{
		r("developer", "", "dev"), r("application", "suite", "vpn"), r("process", "suite.browser", "web"),
		{Match: "*.corp.example", Via: "corp"}, {App: "legacy", Via: "legacy"},
	}}
	cfg.Rules[1].AppMatch.Exclude = []string{"suite.exclude"}
	cfg.Rules[1].AppMatch.Include = []string{"download"}
	policy := p.effective(cfg)
	check := func(name, host string, id *device.AppIdentity, via string) {
		t.Helper()
		for _, network := range []string{"tcp4", "udp4"} {
			g, ok := policy.selectProcess(host+":443", name, network, id)
			if ok != (via != "") || g.Via != via {
				t.Fatal(network, host, name, id, g, ok)
			}
		}
	}
	id := &device.AppIdentity{Team: team, Application: "suite", Code: "suite.browser"}
	check("browser", "example.org", id, "web")
	id.Code = "suite.helper"
	check("renamed", "example.org", id, "vpn")
	check("legacy", "example.org", id, "legacy")
	check("Same label", "example.org", nil, "default")
	check("renamed", "wiki.corp.example", id, "corp")
	check("renamed", "10.0.0.5", id, "")
	id.Code = "suite.exclude"
	check("renamed", "example.org", id, "dev")
	id.Code = "download"
	id.Application = "download"
	check("renamed", "example.org", id, "vpn")
	id.Team = "OTHER12345"
	check("Same label", "example.org", id, "default")
	s := (&gateway{profile: p}).session(cfg)
	for _, target := range s.Targets {
		if target.AppMatch != nil && device.AppName.MatchString(target.App) {
			t.Fatal("old client could bypass based on label")
		}
	}
	if p.revision(cfg) != p.revision(exits.Config{}) {
		t.Fatal("binding changed")
	}
}

func TestAndroidRouting(t *testing.T) {
	const hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const pkg = "test.android.client"
	m := &device.AppMatch{Kind: "android", Team: hash, ID: pkg}
	p := enrollment{Device: "Phone", PublicTCP: "default", managed: true, localGroups: true, settings: &device.ClientSettings{Scope: "full", UDP: "all"}}
	cfg := exits.Config{Groups: map[string][]string{"vpn": {"one"}}, Rules: []exits.Rule{
		{App: pkg, Via: "legacy"}, {App: "Видео", AppMatch: m, Via: "vpn"},
		{Match: "talk.example.org", App: "Видео", AppMatch: m, LocalInterface: "auto", Protocol: "udp", Port: 10000},
	}}
	policy := p.effective(cfg)
	id := &device.AppIdentity{Team: hash, Application: pkg, Code: pkg}
	for _, netw := range []string{"udp4", "tcp4"} {
		g, ok := policy.selectProcess("example.org:443", pkg, netw, id)
		if !ok || g.Via != "vpn" {
			t.Fatal("priority", g)
		}
		other := *id
		other.Team = hash[:70] + "0"
		for _, miss := range []*device.AppIdentity{nil, &other} {
			g, ok = policy.selectProcess("example.org:443", pkg, netw, miss)
			if !ok || g.Via != "legacy" {
				t.Fatal("signer fallback", g)
			}
		}
	}
	local, ok := policy.selectProcess("talk.example.org:10000", pkg, "udp4", id)
	if !ok || local.LocalInterface != "auto" {
		t.Fatal("media path", local)
	}
	if _, ok = policy.selectProcess("talk.example.org:10000", pkg, "udp4", nil); ok {
		t.Fatal("unsigned media")
	}
}
