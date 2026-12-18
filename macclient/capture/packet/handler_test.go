package packet

import (
	"multipassport.local/v2/internal/device"
	"testing"
)

func TestAndroidDatagramSelection(t *testing.T) {
	s := device.Session{PublicTCP: true, Settings: &device.ClientSettings{Scope: "full", UDP: "rules"},
		Targets: []device.Target{
			{Address: "talk.example.org:10000", Protocol: "udp", App: "example.talk", LocalInterface: "auto"},
			{Address: "work.example.org:443", Protocol: "tcp"},
			{Address: "*.video.example.org:0"},
		}}
	for _, tc := range []struct {
		addr, app string
		allow     bool
	}{
		{"talk.example.org:10000", "example.talk", true},
		{"talk.example.org:10001", "example.talk", false},
		{"talk.example.org:10000", "Android", false},
		{"work.example.org:443", "example.talk", false},
		{"cdn.video.example.org:443", "Android", true},
		{"other.example.org:443", "Android", false},
	} {
		if allowedDatagram(s, tc.addr, "udp4", device.Process{Name: tc.app}) != tc.allow {
			t.Errorf("unexpected UDP decision %+v", tc)
		}
	}
	s.Settings.UDP = "all"
	if !allowedDatagram(s, "other.example.org:443", "udp4", device.Process{Name: "Android"}) ||
		allowedDatagram(s, "work.example.org:443", "udp4", device.Process{Name: "Android"}) {
		t.Fatal("public UDP bypassed a protected destination or failed outside the rules")
	}
}
