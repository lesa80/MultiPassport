package exits

import (
	"net"
	"slices"
	"testing"
)

func TestGatewayAnswers(t *testing.T) {
	for _, addr := range []string{"10.6.0.1", "127.0.0.1", "0.0.0.0", "100.64.0.2", "::1", "224.0.0.1"} {
		if _, err := publicPeers([]net.IP{net.ParseIP(addr)}); err == nil {
			t.Fatal(addr)
		}
	}
	ip := net.ParseIP("203.0.113.7")
	if got, err := publicPeers([]net.IP{ip, ip}); err != nil || !slices.Equal(got, []string{ip.String()}) {
		t.Fatal(got, err)
	}
}
func TestGatewaySocket(t *testing.T) {
	const physical = "0 0 192.168.1.2:56789 203.0.113.7:443 users:((\"client\",pid=100,fd=18))"
	const other = "0 0 172.19.0.1:56789 203.0.113.7:443 users:((\"client\",pid=100,fd=18))"
	links := []Link{{Device: "wlan", Physical: true, Addresses: []string{"192.168.1.2"}}}
	for _, tc := range []struct {
		data, via, pid string
		ok             bool
	}{
		{physical, "wlan", "100", true}, {physical, "tun0", "100", false}, {other, "wlan", "100", false}, {physical, "wlan", "101", false}, {physical + "\n" + other, "wlan", "100", false},
	} {
		dev, err := establishedPath(tc.data, []string{"wlan"}, links, func(pid string) bool { return pid == tc.pid }, func(a, b, c string) (string, error) { return tc.via, nil })
		if tc.ok != (err == nil) || (tc.ok && dev != "wlan") {
			t.Fatal(tc, dev, err)
		}
	}
}
