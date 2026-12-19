package exits

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
)

func TestNetworkProfile(t *testing.T) {
	raw := []byte(`{"timeoutSeconds":6,"exits":{"lan":{"type":"physical","probe":"https://example.com"},"alpha":{"type":"vpn","device":"xy1","probe":"https://example.com"},"beta":{"type":"vpn","device":"xy2","probe":"https://example.com"}},"groups":{"default":["lan"]}}`)
	c, err := Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	before := c.Revision()
	r := SystemRoute{Kind: "return", Protocol: "udp", Port: 443}
	gw := SystemRoute{Kind: "gateway", Exit: "alpha", Host: "edge.example.com", Protocol: "tcp", Port: 443, Via: "beta"}
	c.SystemRoutes = []SystemRoute{r, gw, {Kind: "dns", Exit: "lan"}}
	data, _ := json.Marshal(c)
	if _, err := Load(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []SystemRoute{r, {Kind: "return", Protocol: "udp", Port: -1}, {Kind: "exec"}, {Kind: "dns", Exit: "unknown"}, {Kind: "dns", Exit: "lan", Host: "8.8.8.8"},
		{Kind: "gateway", Exit: "alpha", Via: "beta", Host: "192.168.0.1", Protocol: "tcp", Port: 443},
		{Kind: "gateway", Exit: "beta", Via: "alpha", Host: "edge.example.net", Protocol: "tcp", Port: 443}} {
		c.SystemRoutes = []SystemRoute{r, gw, bad}
		if c.ValidateSystemRoutes() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	c.SystemRoutes = []SystemRoute{r}
	if targets, err := c.SystemTargets(context.Background()); err != nil || targets[0].Port != 443 {
		t.Fatal(targets, err)
	}
	c.SystemRoutes = []SystemRoute{}
	if before != c.Revision() {
		t.Fatal("empty route list changed old revision")
	}
}

func TestDedicatedGatewayMigration(t *testing.T) {
	c := Config{Exits: map[string]Exit{"corp": {GatewayHost: "vpn.example.org"}}}
	if c.gatewayTable("corp") != GatewayTable || c.gatewayTable("native") != "" {
		t.Fatal("legacy or native")
	}
	c.SystemRoutes = []SystemRoute{{Kind: "return", Protocol: "tcp", Port: 22}, {Kind: "gateway", Exit: "corp", Host: "VPN.example.org", Protocol: "tcp", Port: 443}}
	if c.gatewayTable("corp") != "51901" {
		t.Fatal("wrong table")
	}
	c.SystemRoutes[1].Port = 444
	if c.gatewayTable("corp") != GatewayTable {
		t.Fatal("unrelated rule")
	}
}

func TestDisabledRouteKeepsOriginalIdentityAndActiveTableOrder(t *testing.T) {
	c := Config{Exits: map[string]Exit{"corp": {GatewayHost: "vpn.example.org"}}, SystemRoutes: []SystemRoute{{Kind: "return", Protocol: "tcp", Port: 22}, {Kind: "gateway", Exit: "corp", Host: "vpn.example.org", Protocol: "tcp", Port: 443}}}
	before := c.Revision()
	c.SystemRoutes[0].Disabled = true
	if len(c.ActiveRoutes()) != 1 || c.gatewayTable("corp") != "51900" {
		t.Fatal(c)
	}
	c.SystemRoutes[0].Disabled = false
	if before != c.Revision() || c.gatewayTable("corp") != "51901" {
		t.Fatal("lossy toggle")
	}
}
