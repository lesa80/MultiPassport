package exits

import (
	"net/netip"
	"testing"
)

func TestAddressRestriction(t *testing.T) {
	for _, private := range []bool{true, false} {
		f := addressFilter{private: private, local: map[netip.Addr]bool{netip.MustParseAddr("192.168.1.10"): true}}
		for ip, ok := range map[string]bool{"10.1.0.2": private, "1.1.1.1": true, "192.168.1.10": false, "127.0.0.1": false, "169.254.169.254": false, "0.0.0.0": false, "198.18.0.1": false, "224.0.0.1": false, "::1": false} {
			if f.allows(netip.MustParseAddr(ip)) != ok {
				t.Fatal(ip)
			}
		}
	}
}
