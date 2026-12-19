package exits

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
)

func pilot(t *testing.T) Config {
	t.Helper()
	file, err := os.Open("../../internal/exits/testdata/legacy-vpn.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cfg, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	// Avoid consulting the host's systemd and network during unit tests.
	cfg.Exits["ngate"] = Exit{Type: "vpn"}
	cfg.Exits["amnezia"] = Exit{Type: "vpn"}
	cfg.Exits["sota"] = Exit{Type: "vpn", Address: "10.10.0.1"}
	return cfg
}

func TestSelection(t *testing.T) {
	links := []Link{
		{Device: "wifi0", Physical: true, Metric: 600},
		{Device: "vpn9", Addresses: []string{"10.10.0.1"}},
		{Device: "eth0", Physical: true, Metric: 100},
		{Device: "vpn1", Addresses: []string{"10.11.0.1"}},
	}
	for _, tc := range []struct {
		name, via string
		amnezia   bool
		fail      string
		wantCalls []string
		wantExit  string
		failures  int
	}{
		{"physical by metric", "default", false, "", []string{"eth0"}, "direct", 0},
		{"physical fallback", "direct", false, "eth0", []string{"eth0", "wifi0"}, "direct", 1},
		{"no corporate fallback", "corporate", false, "", nil, "", 1},
		{"missing primary", "external", false, "", []string{"vpn9"}, "sota", 1},
		{"primary healthy", "external", true, "", []string{"vpn1"}, "amnezia", 0},
		{"failed primary", "external", true, "vpn1", []string{"vpn1", "vpn9"}, "sota", 1},
		{"both unavailable", "external", false, "vpn9", []string{"vpn9"}, "", 2},
		{"secondary only", "secondary", true, "", []string{"vpn9"}, "sota", 0},
		{"no implicit fallback", "amnezia", true, "vpn1", []string{"vpn1"}, "", 1},
		{"unknown group", "typo", true, "", nil, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := pilot(t)
			if tc.amnezia {
				c.Exits["amnezia"] = Exit{Type: "vpn", Device: "vpn1"}
			}
			var called []string
			dial := func(_ Exit, ctx context.Context, dev, target string) (net.Conn, error) {
				called = append(called, dev)
				if _, ok := ctx.Deadline(); !ok || target != "example.org:443" {
					t.Fatal("missing deadline or wrong target")
				}
				if dev == tc.fail {
					return nil, errors.New("test dial error")
				}
				a, b := net.Pipe()
				t.Cleanup(func() { b.Close() })
				return a, nil
			}
			conn, result, err := c.connect(context.Background(), tc.via, "example.org:443", links, dial)
			if conn != nil {
				defer conn.Close()
			}
			if (err == nil) != (tc.wantExit != "") || result.Exit != tc.wantExit || len(result.Failures) != tc.failures || !slices.Equal(called, tc.wantCalls) {
				t.Fatalf("calls=%v result=%+v err=%v", called, result, err)
			}
		})
	}
}

func TestVPNBinding(t *testing.T) {
	e := Exit{Type: "vpn", Address: "10.10.0.1"}
	a := Link{Device: "tun1", Addresses: []string{e.Address}}
	b := Link{Device: "tun5", Addresses: []string{e.Address}}
	if _, err := selectLinks(e, []Link{a, b}); err == nil {
		t.Fatal("ambiguous VPN accepted")
	}
	if names, err := selectLinks(e, []Link{b}); err != nil || !slices.Equal(names, []string{"tun5"}) {
		t.Fatal(names, err)
	}
	b.Physical = true
	if _, err := selectLinks(e, []Link{b}); err == nil {
		t.Fatal("physical interface accepted as VPN")
	}
}

func TestInvalidConfig(t *testing.T) {
	const cfg = `{"timeoutSeconds":5,"exits":{"one":{"type":"vpn","probe":"https://example.org","dns":["10.0.0.1"]}},"groups":{"main":["one"]}}`
	if _, err := Load(strings.NewReader(cfg)); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{"https:", "http:"}, {"10.0.0.1", "bad"}, {"5", "0"}, {"main", "one"},
		{`["one"]`, `["two"]`}, {`["one"]`, `["one","one"]`}, {"dns", "dnas"},
	} {
		bad := strings.Replace(cfg, pair[0], pair[1], 1)
		if _, err := Load(strings.NewReader(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
