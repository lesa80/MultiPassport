package main

import (
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
	"testing"
)

func trafficPlan() device.Session {
	return device.Session{Groups: []device.Group{{ID: "first"}, {ID: "actual"}}, Outside: []device.OutsideGroup{{ID: "rule"}}}
}

func TestTrafficIsolation(t *testing.T) {
	h := new(history)
	flow := func(source, id string) *event {
		e := h.begin("example.org:443", "first", "", "")
		e.Source = source
		e.Result = exits.Result{Group: id, Exit: "vpn"}
		return e
	}
	a := flow("mac", "actual")
	h.record(a, true, 1234)
	h.subscribe("mac", trafficPlan())
	if h.subscribe("mac", trafficPlan()) != nil {
		t.Fatal("two streams")
	}
	h.record(a, true, 456)
	h.record(a, false, 100)
	if got := h.sampleTraffic("mac")["actual"]; got.Down != 456 || got.Up != 100 {
		t.Fatal(got)
	}
	h.finish(a, nil)
	for _, pair := range [][2]string{{"other", "actual"}, {"mac", "unknown"}, {"mac", "@device"}} {
		b := flow(pair[0], pair[1])
		h.record(b, true, 777)
		h.finish(b, nil)
	}
	b := flow("mac", "rule")
	b.retried = 70
	h.record(b, false, 171)
	h.finish(b, nil)
	got := h.sampleTraffic("mac")
	if len(got) != 3 || got["first"].Down != 0 || got["actual"].Down != 456 || got["rule"].Up != 101 {
		t.Fatal(got)
	}
	h.unsubscribe("mac")
	if len(h.windows) != 0 {
		t.Fatal("subscription leaked")
	}
	h.subscribe("mac", trafficPlan())
	if h.sampleTraffic("mac")["actual"].Down != 0 {
		t.Fatal("old session leaked")
	}
}

func BenchmarkTraffic(b *testing.B) {
	for _, name := range []string{"off", "on"} {
		b.Run(name, func(b *testing.B) {
			h := new(history)
			if name == "on" {
				h.subscribe("mac", trafficPlan())
			}
			for i := 0; i < 128; i++ {
				e := h.begin("", "first", "", "")
				e.Source = "mac"
				e.Group = "actual"
				e.Exit = "vpn"
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				e := h.begin("", "first", "", "")
				e.Source = "mac"
				e.Group = "actual"
				e.Exit = "vpn"
				for j := 0; j < 32; j++ {
					h.record(e, j%2 == 0, 16384)
				}
				h.finish(e, nil)
				if name == "on" && i%256 == 0 {
					h.sampleTraffic("mac")
				}
			}
		})
	}
}
