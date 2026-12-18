package device

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestAppMatch(t *testing.T) {
	const team = "DEV1234567"
	id := &AppIdentity{Team: team, Code: "app.helper", Application: "org.app", Label: "My App"}
	back, err := ParseAppIdentity(id.header())
	if err != nil || back == nil || *back != *id {
		t.Fatal(back, err)
	}
	for _, s := range []string{"bad", base64.RawURLEncoding.EncodeToString([]byte("{}")), base64.RawURLEncoding.EncodeToString([]byte(`{"team":"DEV1234567","code":"../cli","application":"org.app"}`))} {
		if _, err := ParseAppIdentity(s); err == nil {
			t.Fatal("invalid identity accepted")
		}
	}
	if SignedApp(-1, time.Now()) != nil {
		t.Fatal("invalid pid")
	}
	for _, m := range []*AppMatch{
		{Team: team, Kind: "application", ID: "org.app"},
		{Team: team, Kind: "process", ID: "app.helper"},
		{Team: team, Kind: "developer"},
	} {
		other := *id
		other.Team = "OTHER12345"
		if !m.Valid() || !m.Matches(id) || m.Matches(nil) || m.Matches(&other) {
			t.Fatal(m)
		}
	}
	m := &AppMatch{Kind: "application", Team: team, ID: "org.app", Exclude: []string{id.Code}, Include: []string{"cli"}}
	if !m.Valid() || m.Matches(id) {
		t.Fatal("excluded component")
	}
	cli := &AppIdentity{Team: team, Code: "cli", Application: "cli"}
	if !m.Matches(cli) {
		t.Fatal("standalone cli missing")
	}
	cli.Team = "OTHER12345"
	if m.Matches(cli) {
		t.Fatal("included process crossed publisher boundary")
	}
	m.Include = append(m.Include, id.Code)
	if m.Valid() {
		t.Fatal("conflicting component choices")
	}
	for _, bad := range []*AppMatch{
		{Kind: "process", Team: team}, {Kind: "unknown", Team: team},
		{Kind: "developer", Team: team, ID: "app"}, {Kind: "developer", Team: "*"},
		{Kind: "application", Team: team, ID: "org.app", Include: []string{"*"}},
	} {
		if bad.Valid() {
			t.Fatal(bad)
		}
	}
}

func TestLocalAppIdentity(t *testing.T) {
	id := &AppIdentity{Team: "DEV1234567", Code: "app.helper", Application: "org.app"}
	match := &AppMatch{Kind: "application", Team: id.Team, ID: id.Application}
	s := Session{PublicTCP: true, Groups: []Group{{ID: "vpn"}}, Targets: []Target{
		{Address: ":0", App: "#signed", AppMatch: match, Primary: "vpn"},
		{Address: "*.corp.example:443", Primary: "office"},
	}}
	off := []string{"vpn"}
	if _, local := s.LocalRule("other.net:443", "app.helper", "tcp4", off); local {
		t.Fatal("unsigned match")
	}
	if _, local := s.localRule("other.net:443", "renamed", "tcp4", off, id); !local {
		t.Fatal("signed match")
	}
	if _, local := s.localRule("wiki.corp.example:443", "renamed", "tcp4", off, id); local {
		t.Fatal("lost address exception")
	}
	if _, local := s.localRule("10.0.0.2:443", "renamed", "tcp4", off, id); local {
		t.Fatal("private bypass")
	}
}

func TestAndroidPin(t *testing.T) {
	const pkg = "org.example.video"
	const hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	id := &AppIdentity{Team: hash, Code: pkg, Application: pkg, Label: "Видео"}
	m := &AppMatch{Kind: "android", ID: pkg, Team: hash}
	got, err := ParseAppIdentity(id.header())
	if err != nil || !m.Valid() || !m.Matches(got) || !got.ValidFor(pkg) || got.ValidFor("org.example.other") || m.Matches(nil) {
		t.Fatal(got, err)
	}
	for _, bad := range []AppMatch{
		{Kind: "developer", Team: hash},
		{Kind: "android", Team: "DEV1234567", ID: pkg},
		{Kind: "android", Team: hash[:20], ID: pkg},
		{Kind: "android", Team: hash, ID: pkg, Include: []string{pkg}},
	} {
		if bad.Valid() {
			t.Fatal(bad)
		}
	}
	id.Team = hash[:70] + "0"
	if m.Matches(id) {
		t.Fatal("rotated signer matched")
	}
	id.Team = hash
	id.Application = "org.example.other"
	if id.Valid() || m.Matches(id) {
		t.Fatal("mixed package and code")
	}
	id.Code = id.Application
	if m.Matches(id) {
		t.Fatal("another package of same publisher matched")
	}
}
