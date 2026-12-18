package exits

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
)

func TestGroupOrder(t *testing.T) {
	c := pilot(t)
	c.Exits["amnezia"] = Exit{Type: "vpn", Device: "vpn1"}
	c.Groups["backup"] = []string{"sota", "direct"}
	c = c.Migrate(nil)
	links := []Link{{Device: "vpn1"}, {Device: "vpn9", Addresses: []string{"10.10.0.1"}}, {Device: "eth0", Physical: true}}
	for _, tc := range []struct {
		success string
		calls   []string
		group   string
		tried   []string
	}{
		{"vpn1", []string{"vpn1"}, "external", []string{"external"}},
		{"vpn9", []string{"vpn1", "vpn9"}, "external", []string{"external"}},
		{"eth0", []string{"vpn1", "vpn9", "eth0"}, "backup", []string{"external", "backup"}},
		{"", []string{"vpn1", "vpn9", "eth0"}, "", []string{"external", "backup"}},
	} {
		var calls []string
		conn, result, err := c.connectQueue(context.Background(), []string{"external", "backup"}, "example.org:443", links, func(_ Exit, ctx context.Context, dev, target string) (net.Conn, error) {
			calls = append(calls, dev)
			if dev != tc.success {
				return nil, errors.New("timeout")
			}
			a, b := net.Pipe()
			t.Cleanup(func() { b.Close() })
			return a, nil
		})
		if conn != nil {
			conn.Close()
		}
		if (err == nil) != (tc.success != "") || !slices.Equal(tc.calls, calls) || result.Group != tc.group || !slices.Equal(tc.tried, result.TriedGroups) {
			t.Fatalf("got calls=%v result=%+v err=%v", calls, result, err)
		}
		if tc.group == "backup" && (result.ChainID != c.Groups["backup"][1] || len(result.Failures) != 2 || !strings.HasPrefix(result.Failures[0], "external: ")) {
			t.Fatal(result)
		}
	}
}

func TestQueueCancellation(t *testing.T) {
	c := pilot(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	_, r, err := c.connectQueue(ctx, []string{"default", "secondary"}, "example.org:443", []Link{{Device: "eth0", Physical: true}}, func(Exit, context.Context, string, string) (net.Conn, error) {
		calls++
		cancel()
		return nil, context.Canceled
	})
	if calls != 1 || !errors.Is(err, context.Canceled) || len(r.TriedGroups) != 1 {
		t.Fatal(calls, r, err)
	}
}

func TestRuleQueue(t *testing.T) {
	c := exampleProfile(t).Migrate(nil)
	c.Rules = []Rule{{Match: "*.org", Via: "default"}, {Match: "x.org", Via: "external", FallbackGroups: []string{"secondary", "corporate"}}}
	next, err := reload(c)
	if err != nil {
		t.Fatal(err)
	}
	q, condition := next.SelectQueue("auto", "x.org:443")
	if !slices.Equal(q, []string{"external", "secondary", "corporate"}) || condition != "x.org" {
		t.Fatal(q, condition)
	}
	q, _ = next.SelectQueue("secondary", "x.org:443")
	if !slices.Equal(q, []string{"secondary"}) {
		t.Fatal(q)
	}
	for _, bad := range [][]string{{"external"}, {"default", "default"}, {"missing"}, {"direct"}, {""}} {
		c.Rules[1].FallbackGroups = bad
		if _, err = reload(c); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestUnmatchedDefaultGroups(t *testing.T) {
	c := exampleProfile(t).Migrate(nil)
	c.Rules = []Rule{{Match: "*.test", Via: "corporate"}}
	if q, _, unmatched := c.SelectRoute("auto", "example.org:443"); !unmatched || !slices.Equal(q, []string{"default"}) {
		t.Fatal(q)
	}
	c.Routing.DefaultGroups = []string{"default", "secondary", "external"}
	updated, err := reload(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		via, host string
		order     []string
		fallback  bool
	}{
		{"auto", "example.org:443", c.Routing.DefaultGroups, true},
		{"auto", "x.test:443", []string{"corporate"}, false},
		{"direct", "example.org:443", []string{"direct"}, false},
	} {
		if q, _, unmatched := updated.SelectRoute(tc.via, tc.host); unmatched != tc.fallback || !slices.Equal(q, tc.order) {
			t.Fatal(q, unmatched)
		}
	}
	for _, invalid := range [][]string{{}, {"direct"}, {"missing"}, {"default", "default"}, {"default", "invalid"}} {
		c.Routing.DefaultGroups = invalid
		if _, err := c.Plan(); err == nil {
			t.Fatal(invalid)
		}
	}
}

func TestResponseRetry(t *testing.T) {
	c := pilot(t)
	c.Exits["amnezia"] = Exit{Type: "vpn", Device: "vpn1"}
	c = c.Migrate(nil)
	links := []Link{{Device: "vpn1"}, {Device: "vpn9", Addresses: []string{"10.10.0.1"}}, {Device: "eth0", Physical: true}}
	order := []string{"default", "secondary", "external"}
	dial := func(_ Exit, _ context.Context, dev, target string) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		return a, nil
	}
	for _, success := range []int{1, 2, 3, 0} {
		var checked []string
		conn, res, err := c.attemptQueue(context.Background(), order, "example.org:443", links, dial, func(conn net.Conn, r Result) error {
			checked = append(checked, r.Group)
			if len(checked) == success {
				return nil
			}
			return errors.New("no reply")
		})
		if conn != nil {
			conn.Close()
		}
		if success == 0 {
			if err == nil || res.Group != "" || len(res.Failures) != 3 {
				t.Fatal(res)
			}
		} else if err != nil || res.Group != order[success-1] || len(res.Failures) != success-1 {
			t.Fatal(err, res)
		}
		if !slices.Equal(checked, order[:len(checked)]) || !slices.Equal(checked, res.TriedGroups) {
			t.Fatal(checked, res)
		}
	}
}

func TestRuleInheritsSharedQueue(t *testing.T) {
	c := exampleProfile(t).Migrate(nil)
	c.Rules = []Rule{
		{Match: "*.org", Via: "corporate"},
		{Match: "x.org", Via: "auto"},
		{Match: "y.org", Via: "default"},
	}
	for _, order := range [][]string{nil, {"secondary", "default", "external"}, {"external", "secondary"}} {
		c.Routing.DefaultGroups = order
		next, err := reload(c)
		if err != nil {
			t.Fatal(err)
		}
		want := order
		if want == nil {
			want = []string{"default"}
		}
		q, condition, shared := next.SelectRoute("auto", "x.org:443")
		if !shared || condition != "x.org" || !slices.Equal(q, want) {
			t.Fatal(q, condition, shared)
		}
		q[0] = "changed"
		if again, _ := next.SelectQueue("auto", "x.org:443"); !slices.Equal(again, want) {
			t.Fatal("shared order mutated", again)
		}
		for host, group := range map[string]string{"y.org": "default", "z.org": "corporate"} {
			if q, _, shared := next.SelectRoute("auto", host+":443"); shared || !slices.Equal(q, []string{group}) {
				t.Fatal(host, q, shared)
			}
		}
	}
	c.Rules[1].FallbackGroups = []string{"default"}
	if _, err := reload(c); err == nil {
		t.Fatal("shared and manual orders combined")
	}
}
