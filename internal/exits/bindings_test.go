package exits

import (
	"strings"
	"testing"
)

func TestTUNOwnership(t *testing.T) {
	rows := []TunnelOwner{{Device: "tun0", Index: 8, Unit: "example.service"}}
	links := []Link{{Device: "tun0", Index: 8, Addresses: []string{"10.10.0.1"}}}
	verify := func(expected string) {
		t.Helper()
		name, err := ownerDevice("example.service", rows, links)
		if name != expected || (err == nil) != (expected != "") {
			t.Fatal(name, err)
		}
	}
	verify("tun0")
	links[0].Index = 9
	verify("")
	rows[0] = TunnelOwner{Device: "tun7", Index: 10, Unit: "example.service"}
	links = append(links, Link{Device: "tun7", Index: 10, Addresses: []string{"10.22.0.1"}})
	verify("tun7")
	rows = append(rows, TunnelOwner{Device: "tun0", Index: 9, Unit: "example.service"})
	verify("")
	rows = nil
	verify("")
}
func TestBindingProfiles(t *testing.T) {
	uuid := "970ba106-96a4-478c-be67-ad9ecae13776"
	active := parseProfiles("tun1:" + uuid + ":tun:/run/NetworkManager/system-connections/x:tun1\nwg0:" + uuid + ":wireguard:/etc/NetworkManager/system-connections/X:Work: West")
	if active["wg0"].UUID != uuid || active["wg0"].Name != "Work: West" || active["tun1"].UUID != "" {
		t.Fatal(active)
	}
	for _, id := range []string{"unit:example.service", "nm:" + uuid, "unit:openvpn@home.service"} {
		if !validBinding(id) {
			t.Fatal(id)
		}
	}
	for _, id := range []string{"nm:", "unit:../name.service", "unit:-test.service", "unit:x.service\narg", "unit:example.timer"} {
		if validBinding(id) {
			t.Fatal(id)
		}
	}
	for _, extra := range []string{"", `,"device":"tun7"`, `,"address":"10.0.0.1"`, `,"service":"other.service"`} {
		_, err := Load(strings.NewReader(`{"timeoutSeconds":3,"exits":{"vpn":{"probe":"https://example.org","type":"vpn","autoLink":"unit:example.service"` + extra + `}},"groups":{"default":["vpn"]}}`))
		if (err == nil) != (extra == "") {
			t.Fatal(extra, err)
		}
	}
}
