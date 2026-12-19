package exits

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"reflect"
	"slices"
	"testing"
)

func exampleProfile(t *testing.T) Config {
	t.Helper()
	f, err := os.Open("../../internal/exits/testdata/legacy-vpn.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	c.Rules = []Rule{{Name: "one", Match: "example.org", Via: "ngate", Device: "MacBook", Private: true, App: "App", Port: 443}, {Name: "two", Match: "*.example.org", Via: "external", Disabled: true}}
	return c
}
func reload(c Config) (Config, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return Config{}, err
	}
	return Load(bytes.NewReader(b))
}
func TestMigration(t *testing.T) {
	c := exampleProfile(t)
	old := c.Revision()
	n, err := reload(c.Migrate(nil))
	if err != nil {
		t.Fatal(err)
	}
	if old != c.Revision() || n.Migrate(nil).Revision() != n.Revision() {
		t.Fatal("not idempotent")
	}
	for group, order := range c.Groups {
		var got []string
		for _, key := range n.Groups[group] {
			id, _ := n.target(key, nil)
			got = append(got, id)
		}
		if !slices.Equal(order, got) {
			t.Fatal(group, got)
		}
	}
	for i, r := range c.Rules {
		migrated := n.Rules[i]
		if c.Exits[r.Via].Type != "" {
			keys := n.Groups[migrated.Via]
			if len(keys) != 1 || migrated.Via == "corporate" {
				t.Fatal(migrated)
			}
			migrated.Via, _ = n.target(keys[0], nil)
		}
		if !reflect.DeepEqual(migrated, r) {
			t.Fatal(migrated, r)
		}
	}
	if !reflect.DeepEqual(c.Exits, n.Exits) {
		t.Fatal("changed transports")
	}
}
func TestInvalidRouting(t *testing.T) {
	for _, bad := range []func(Config){
		func(c Config) { c.Rules[0].Via = "ngate" },
		func(c Config) { c.Groups["default"] = []string{"direct"} },
		func(c Config) { c.Groups["default"] = []string{} },
		func(c Config) { c.Groups["default"] = []string{c.Groups["external"][0], c.Groups["external"][0]} },
		func(c Config) { c.Routing.Chains[c.Groups["default"][0]] = []string{"direct", "ngate", "ngate"} },
		func(c Config) { c.Routing.Chains[c.Groups["default"][0]] = []string{"direct", "amnezia"} },
		func(c Config) { c.Routing.Chains[c.Groups["default"][0]] = []string{"ngate"} },
		func(c Config) { c.Routing.Names["default"] = "" },
	} {
		c := exampleProfile(t).Migrate(nil)
		bad(c)
		if _, err := reload(c); err == nil {
			t.Fatal(c)
		}
	}
}
func TestMediaAndPriority(t *testing.T) {
	c := exampleProfile(t).Migrate(nil)
	for _, m := range []string{"wifi", "lan"} {
		c.Routing.Chains[m] = []string{m + ":direct"}
		c.Routing.Names[m] = "via " + m
	}
	c.Groups["default"] = []string{"wifi", "lan"}
	c, err := reload(c)
	if err != nil {
		t.Fatal(err)
	}
	var tried []string
	all := []Link{{Physical: true, Device: "eth0"}, {Physical: true, Device: "wlan0", WiFi: true, Metric: 100}}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_, res, err := c.connect(context.Background(), "default", "example.org:443", all, func(_ Exit, _ context.Context, d, _ string) (net.Conn, error) {
		tried = append(tried, d)
		if d == "wlan0" {
			return nil, fmt.Errorf("offline")
		}
		return a, nil
	})
	if err != nil || !slices.Equal(tried, []string{"wlan0", "eth0"}) || res.ChainID != "lan" {
		t.Fatal(err, res, tried)
	}
}
