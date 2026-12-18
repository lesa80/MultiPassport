package exits

import "testing"

func TestAppOnlyValidationAndOrder(t *testing.T) {
	app := Rule{App: "Install", Via: "default"}
	cfg := Config{Groups: map[string][]string{"default": {"lan"}}, Rules: []Rule{
		app, {Match: "0.0.0.0/0", Via: "default"}, {Match: "download.example.org", Via: "default"},
		{App: "Install", Match: "*.example.org", Via: "default"},
		{App: "Install", Port: 443, Protocol: "tcp", Via: "auto"},
	}}
	if err := cfg.validateRules(); err != nil {
		t.Fatal(err)
	}
	got := cfg.Ordered("")
	if got[0].App != "Install" || got[0].Match != "*.example.org" || got[1].Match != "download.example.org" ||
		got[2].Match != "0.0.0.0/0" || got[3].Port != 443 || got[4].Condition() != "Любой адрес · Install" {
		t.Fatal(got)
	}
	for _, bad := range []Rule{app, {Port: 443, Via: "default"}, {App: " ", Via: "default"}, {App: "*", Via: "default"}} {
		cfg.Rules = []Rule{app, bad}
		if cfg.validateRules() == nil {
			t.Fatal("invalid or duplicate rule", bad)
		}
	}
}

func TestSpecificity(t *testing.T) {
	c := Config{Rules: []Rule{
		{Match: "*.test", Via: "physical"},
		{Match: "*.corp.test", Port: 443, Via: "vpn"},
		{Match: "xyz.test", Via: "other"},
		{Match: "disabled.test", Via: "other", Disabled: true},
		{Match: "mail.corp.test", Via: "office"},
		{Match: "10.0.0.0/8", Via: "lan"},
		{Match: "10.6.0.0/16", Via: "subnet"},
		{Match: "10.6.0.42", Port: 9001, Via: "service"},
	}}
	before := c.Revision()
	for addr, want := range map[string]string{
		"XYZ.test.:443": "other", "x.xyz.test:443": "physical", "corp.test:443": "physical", "x.corp.test:443": "vpn", "mail.corp.test:443": "office",
		"x.corp.test:80": "physical", "disabled.test:443": "physical", "10.6.0.42:9001": "service", "10.6.0.42:80": "subnet", "10.8.1.1:80": "lan",
	} {
		if got, _ := c.Select("auto", addr); got != want {
			t.Errorf("%s: %s want %s", addr, got, want)
		}
	}
	if before != c.Revision() {
		t.Fatal("mutated order")
	}
}

func TestCombinedDomainWithRegionalSuffixAndException(t *testing.T) {
	// The panel represents a domain including its subdomains as two conditions.
	c := Config{Rules: []Rule{
		{Match: "*.test", Via: "physical"},
		{Match: "corp.test", Via: "vpn"},
		{Match: "*.corp.test", Via: "vpn"},
		{Match: "mail.corp.test", Via: "office"},
	}}
	for addr, want := range map[string]string{
		"corp.test:443": "vpn", "a.b.corp.test:443": "vpn", "mail.corp.test:443": "office",
		"othercorp.test:443": "physical", "corp.test.example.org:443": "default",
	} {
		if got, _ := c.Select("auto", addr); got != want {
			t.Errorf("%s: %s want %s", addr, got, want)
		}
	}
}
