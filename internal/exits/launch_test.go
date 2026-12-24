package exits

import "testing"

func TestApprovedGatewayScope(t *testing.T) {
	a := ApprovedGateway{"vpn", "unit.service", "8.8.8.8", 443}
	e := Exit{AutoLink: "unit:unit.service", Service: "unit.service"}
	l := Exit{Type: "physical"}
	if !a.allows("vpn", e, l, nil) || a.allows("else", e, l, nil) || a.allows("vpn", e, Exit{Type: "vpn"}, nil) || a.allows("vpn", e, l, []Link{{Addresses: []string{a.Address}}}) {
		t.Fatal("binding")
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.2", "198.18.0.1", "bad"} {
		a.Address = ip
		if a.allows("vpn", e, l, nil) {
			t.Fatal(ip)
		}
	}
}
