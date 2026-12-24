package exits

import "testing"

func TestOutletState(t *testing.T) {
	c := Config{Groups: map[string][]string{"x": {"key"}}, Routing: &Routing{Chains: map[string][]string{"key": {"wifi:default", "vpn"}}}}
	s := []State{{ID: "vpn", Devices: []string{"tunnel"}}}
	if c.OutletState("x", s, nil) != "ready" || c.OutletState("x", s, map[string]int64{"vpn": 1}) != "paused" || c.OutletState("x", nil, nil) != "unavailable" {
		t.Fatal("incorrect route state")
	}
}
