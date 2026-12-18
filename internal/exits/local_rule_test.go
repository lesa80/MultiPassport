package exits

import "testing"

func TestDeviceRuleValidation(t *testing.T) {
	cfg := Config{Groups: map[string][]string{"default": {"wan"}}, Rules: []Rule{{Match: "media.example.org", LocalInterface: "auto"}}}
	for _, v := range []string{"wifi", "ethernet", "auto", "en0", "vpn", ""} {
		cfg.Rules[0].LocalInterface = v
		valid := v == "auto" || v == "wifi" || v == "ethernet"
		if (cfg.validateRules() == nil) != valid {
			t.Fatal(v)
		}
	}
	cfg.Rules[0].LocalInterface = "auto"
	cfg.Rules[0].Via = "default"
	if cfg.validateRules() == nil {
		t.Fatal("server and local")
	}
	cfg.Rules[0].Via = ""
	cfg.Rules[0].FallbackGroups = []string{"default"}
	if cfg.validateRules() == nil {
		t.Fatal("fallback leak")
	}
}
