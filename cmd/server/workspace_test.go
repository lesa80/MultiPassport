package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"multipassport.local/v2/internal/exits"
)

func checkWorkspace(t *testing.T, before exits.Config, clients []enrollment) exits.Config {
	t.Helper()
	revision := before.Revision()
	view := before.Workspace()
	data, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	after, err := exits.Load(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if before.Revision() != revision || after.Workspace().Revision() != after.Revision() {
		t.Fatal("migration mutated its source or is not idempotent")
	}
	if !reflect.DeepEqual(before.Exits, after.Exits) || !reflect.DeepEqual(before.Health, after.Health) ||
		!reflect.DeepEqual(before.DefaultQueue("default"), after.DefaultQueue("default")) || len(before.Rules) != len(after.Rules) {
		t.Fatal("routes changed")
	}
	if before.Routing != nil {
		if !reflect.DeepEqual(before.Routing.Chains, after.Routing.Chains) || before.Routing.Failover != after.Routing.Failover || before.Routing.Notify != after.Routing.Notify {
			t.Fatal("transport changed")
		}
		for k, v := range before.Groups {
			if !reflect.DeepEqual(v, after.Groups[k]) || before.Routing.Names[k] != after.Routing.Names[k] {
				t.Fatalf("connection changed: %s", k)
			}
		}
	}
	for i, r := range after.Rules {
		r.RuleGroup = before.Rules[i].RuleGroup
		if !reflect.DeepEqual(before.Rules[i], r) {
			t.Fatalf("condition %d changed", i)
		}
	}
	for i, e := range clients {
		g := gateway{profile: e}
		if !reflect.DeepEqual(g.session(before), g.session(after)) || !reflect.DeepEqual(e.effective(before), e.effective(after)) {
			t.Fatalf("client %d: session or grants changed", i)
		}
	}
	return after
}

func TestRuleGroupMigration(t *testing.T) {
	c := freshOutlet(t).cfg.Migrate(nil)
	c.Rules = []exits.Rule{
		{Match: "*.example", Via: "default"}, {Match: "mail.example", Via: "default"},
		{Device: "phone", Match: "*.example", Via: "auto"}, {Match: "audio.example", LocalInterface: "wifi"},
		{Match: "test.example", LocalInterface: "wifi", Disabled: true},
	}
	got := checkWorkspace(t, c, []enrollment{{Device: "phone", managed: true, localGroups: true, PublicTCP: "default", BindingRevision: "binding"}})
	if len(got.Routing.RuleGroups) != 2 || got.Rules[2].RuleGroup != "" || got.Rules[0].RuleGroup != got.Rules[1].RuleGroup {
		t.Fatal("group boundaries")
	}
	bad := func() {
		data, _ := json.Marshal(got)
		if _, err := exits.Load(bytes.NewReader(data)); err == nil {
			t.Fatal("invalid group accepted")
		}
	}
	got.Rules[0].Via = "auto"
	bad()
	got.ApplyRuleGroups()
	if got.Rules[0].Via != "default" {
		t.Fatal("group route not compiled")
	}
	got.Rules[0].Device = "phone"
	bad()
	got.Rules[0].Device = ""
	got.Rules[0].RuleGroup = "missing"
	bad()
}
