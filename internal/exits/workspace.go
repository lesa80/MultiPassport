package exits

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"multipassport.local/v2/internal/device"
)

// RuleGroup is an editable route shared within one rule scope. The flattened
// fields on each rule remain the contract for matchers and existing clients.
type RuleGroup struct {
	Name           string             `json:"name"`
	Device         string             `json:"device,omitempty"`
	Via            string             `json:"via"`
	FallbackGroups []string           `json:"fallbackGroups,omitempty"`
	DirectStep     *device.DirectStep `json:"directStep,omitempty"`
	LocalInterface string             `json:"localInterface,omitempty"`
}

// ApplyRuleGroups compiles admin edits before review. Reading a stored profile
// still validates its flattened routes without silently repairing corruption.
func (c *Config) ApplyRuleGroups() {
	if c.Routing == nil || len(c.Routing.RuleGroups) == 0 {
		return
	}
	for i := range c.Rules {
		rule := &c.Rules[i]
		if group, ok := c.Routing.RuleGroups[rule.RuleGroup]; ok && rule.Device == group.Device {
			rule.Via = group.Via
			rule.LocalInterface = group.LocalInterface
			rule.DirectStep = group.DirectStep
			rule.FallbackGroups = slices.Clone(group.FallbackGroups)
		}
	}
}

func (c Config) validateRuleGroups() error {
	var groups map[string]RuleGroup
	if c.Routing != nil {
		groups = c.Routing.RuleGroups
	}
	if len(groups) > 0 && !c.Routing.Connections {
		return fmt.Errorf("для групп правил нужен профиль подключений")
	}
	if len(groups) > 500 {
		return fmt.Errorf("максимум 500 групп правил")
	}
	names := map[[2]string]bool{}
	for id, g := range groups {
		key := [2]string{g.Device, strings.ToLower(g.Name)}
		if !identifier.MatchString(id) || g.Name == "" || strings.TrimSpace(g.Name) != g.Name || utf8.RuneCountInString(g.Name) > 80 || strings.IndexFunc(g.Name, unicode.IsControl) >= 0 || names[key] {
			return fmt.Errorf("проверьте название группы правил %q", g.Name)
		}
		names[key] = true
		if g.DirectStep != nil && (!g.DirectStep.Valid(len(g.FallbackGroups)+1) || g.LocalInterface != "" || g.Via == "auto") {
			return fmt.Errorf("проверьте позицию «Без прокси» в группе %q", g.Name)
		}
		switch {
		case g.LocalInterface != "":
			if !device.ValidLocalInterface(g.LocalInterface) || g.Via != "" || len(g.FallbackGroups) > 0 {
				return fmt.Errorf("некорректный прямой маршрут группы %q", g.Name)
			}
		case g.Via == "auto":
			if len(g.FallbackGroups) > 0 {
				return fmt.Errorf("общая очередь не допускает дополнительные подключения")
			}
		default:
			if c.Groups[g.Via] == nil {
				return fmt.Errorf("неизвестное подключение группы %q", g.Name)
			}
			if err := c.ValidateFallbacks(g.Via, g.FallbackGroups); err != nil {
				return err
			}
		}
	}
	for i, r := range c.Rules {
		if r.RuleGroup == "" {
			continue
		}
		g, ok := groups[r.RuleGroup]
		if !ok || r.Device != g.Device || r.Via != g.Via || r.LocalInterface != g.LocalInterface || !r.DirectStep.Equal(g.DirectStep) || !slices.Equal(r.FallbackGroups, g.FallbackGroups) {
			return fmt.Errorf("правило %d не соответствует группе правил", i+1)
		}
	}
	return nil
}

// Workspace projects rc.2 into the editor without writing the active profile,
// changing client-facing connection IDs or reordering any conditions.
func (c Config) Workspace() Config {
	c = c.Migrate(nil)
	if c.Routing.Connections {
		return c
	}
	r := *c.Routing
	c.Routing = &r
	c.Rules = slices.Clone(c.Rules)
	c.Groups = maps.Clone(c.Groups)
	r.Names = maps.Clone(r.Names)
	r.Connections = true
	r.RuleGroups = map[string]RuleGroup{}
	// Expose unused paths created by rc.2's VPN installer only if doing so
	// leaves every effective VPN parent intact. Never activate a dormant reserve.
	present := map[string]bool{}
	for _, paths := range c.Groups {
		for _, p := range paths {
			id, _ := physicalStep(r.Chains[p][len(r.Chains[p])-1])
			present[id] = true
		}
	}
	for _, p := range slices.Sorted(maps.Keys(r.Chains)) {
		steps := r.Chains[p]
		exit, _ := physicalStep(steps[len(steps)-1])
		if present[exit] || c.Exits[exit].Type != "vpn" {
			continue
		}
		id := "connection-" + exit
		for n := 1; len(id) > 64 || r.Names[id] != ""; n++ {
			id = fmt.Sprintf("connection-%d", n)
		}
		title := r.Names[exit]
		for n := 2; slices.ContainsFunc(slices.Collect(maps.Keys(c.Groups)), func(k string) bool { return strings.EqualFold(r.Names[k], title) }); n++ {
			title = fmt.Sprintf("VPN %d", n)
		}
		c.Groups[id] = []string{p}
		r.Names[id] = title
		if c.validateRouting() != nil {
			delete(c.Groups, id)
			delete(r.Names, id)
			continue
		}
		present[exit] = true
	}
	// Group identical queues only. Never infer the purpose of a domain.
	byRoute := map[string][]int{}
	for i, rule := range c.Rules {
		k, _ := json.Marshal([]any{rule.Device, rule.Via, append([]string{}, rule.FallbackGroups...), rule.LocalInterface, rule.DirectStep})
		byRoute[string(k)] = append(byRoute[string(k)], i)
	}
	for _, key := range slices.Sorted(maps.Keys(byRoute)) {
		ix := byRoute[key]
		if len(ix) < 2 || len(r.RuleGroups) >= 500 {
			continue
		}
		first := c.Rules[ix[0]]
		if len(ix) == 2 {
			other := c.Rules[ix[1]]
			if first.App == other.App && first.Protocol == other.Protocol && first.Port == other.Port && (first.Match == "*."+other.Match || other.Match == "*."+first.Match) {
				continue
			}
		}
		name := r.Names[first.Via]
		if first.Via == "auto" {
			name = "Общая очередь"
		}
		if first.LocalInterface != "" {
			name = "С устройства · " + first.LocalInterface
		}
		for _, k := range first.FallbackGroups {
			name += " → " + r.Names[k]
		}
		id := fmt.Sprintf("rules-%d", ix[0]+1)
		if utf8.RuneCountInString(name) > 80 {
			name = string([]rune(name)[:77]) + "…"
		}
		base := name
		for n := 2; slices.ContainsFunc(slices.Collect(maps.Values(r.RuleGroups)), func(g RuleGroup) bool { return g.Device == first.Device && strings.EqualFold(g.Name, name) }); n++ {
			name = fmt.Sprintf("%.70s · %d", base, n)
		}
		r.RuleGroups[id] = RuleGroup{Name: name, Device: first.Device, Via: first.Via, FallbackGroups: slices.Clone(first.FallbackGroups), LocalInterface: first.LocalInterface, DirectStep: first.DirectStep}
		for _, i := range ix {
			c.Rules[i].RuleGroup = id
		}
	}
	return c
}
