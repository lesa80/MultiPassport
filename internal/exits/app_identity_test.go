package exits

import (
	"testing"

	"multipassport.local/v2/internal/device"
)

func TestSignedRuleValidation(t *testing.T) {
	m := device.AppMatch{Kind: "application", Team: "DEV1234567", ID: "org.browser"}
	a := Rule{App: "Browser", AppMatch: &m, Via: "default"}
	b := a
	b.App = "Other label"
	cfg := Config{Groups: map[string][]string{"default": {"lan"}}, Rules: []Rule{a, b}}
	if cfg.validateRules() == nil {
		t.Fatal("duplicate signing ID accepted")
	}
	other := m
	other.Team = "XYZ1234567"
	cfg.Rules[1].AppMatch = &other
	cfg.Rules[1].App = "Browser"
	if err := cfg.validateRules(); err != nil {
		t.Fatal(err)
	}
	cfg.Rules[1].Match = "example.org"
	cfg.Rules[1].App = ""
	if cfg.validateRules() == nil {
		t.Fatal("selector without app label")
	}
	cfg.Rules[1].App = "Browser"
	other.Team = "*"
	if cfg.validateRules() == nil {
		t.Fatal("bad team accepted")
	}
}

func TestDuplicateComponents(t *testing.T) {
	rule := func(id string, include ...string) Rule {
		return Rule{App: id, Via: "default", AppMatch: &device.AppMatch{Kind: "application", Team: "DEV1234567", ID: id, Include: include}}
	}
	cfg := Config{Groups: map[string][]string{"default": {"lan"}}, Rules: []Rule{rule("suite", "cli"), rule("other", "cli")}}
	if cfg.validateRules() == nil {
		t.Fatal("same process linked twice")
	}
	cfg.Rules[1] = rule("cli")
	if cfg.validateRules() == nil {
		t.Fatal("standalone process already linked")
	}
	cfg.Rules[1].Port = 443
	if err := cfg.validateRules(); err != nil {
		t.Fatal(err)
	}
}
