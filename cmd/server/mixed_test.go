package main

import (
	"bytes"
	"encoding/json"
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
	"testing"
)

func TestMixedRule(t *testing.T) {
	c := freshOutlet(t).cfg.Workspace()
	step := &device.DirectStep{Position: 1, Interface: "auto"}
	c.Routing.RuleGroups = map[string]exits.RuleGroup{"sites": {Name: "Sites", Via: "default", DirectStep: step}}
	c.Rules = []exits.Rule{{Match: "wiki.example", RuleGroup: "sites"}}
	c.ApplyRuleGroups()
	check := func(ok bool) {
		t.Helper()
		data, _ := json.Marshal(c)
		if _, err := exits.Load(bytes.NewReader(data)); (err == nil) != ok {
			t.Fatalf("want valid %v, got %v", ok, err)
		}
	}
	check(true)
	e := enrollment{Device: "phone", managed: true, allowPrivate: true, BindingRevision: "binding"}
	s := (&gateway{profile: e}).session(c)
	if !s.AllowPrivate || !step.Equal(s.Targets[0].DirectStep) || s.Targets[0].DirectLast || s.Targets[0].LocalInterface != "" {
		t.Fatal(s)
	}
	step.Position = 3
	check(false)
	step.Position = 0
	check(false)
	step.Position = 2
	check(true)
	step.Interface = "invalid"
	check(false)
	step.Interface = "auto"
	c.Rules[0].DirectStep = nil
	check(false)
}

func TestMixedStages(t *testing.T) {
	g := grant{Target: device.Target{DirectStep: &device.DirectStep{Position: 3, Interface: "wifi"}}, Via: "first", FallbackGroups: []string{"second", "third", "fourth"}}
	e := enrollment{access: &interfaceAccess{Queue: []string{"second"}, RulesOnly: []string{"third"}}}
	original := g
	e.restrict(&g)
	if g.DirectStep.Position != 2 || original.DirectStep.Position != 3 || g.DirectLast {
		t.Fatal(g)
	}
	for stage, want := range map[string]string{"before:r": "second", "after:r": "third", "before:stale": "", "after:": "", "first:r": ""} {
		x := g
		if ok := x.selectStage(stage, "r"); ok != (want != "") || ok && (x.Via != want || len(x.FallbackGroups) != 0) {
			t.Fatal(x, stage)
		}
	}
	e.access.RulesOnly = nil
	e.restrict(&g)
	if !g.DirectLast || g.selectStage("after:r", "r") {
		t.Fatal(g)
	}
}
