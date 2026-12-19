package exits

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Groups contain chain IDs in the new format. Labels never take part in
// matching. A physical exit also supplies two media-specific selectors.
// QueueOff records the return slot (1-based, 0 for rules only).
// Disabled IDs never enter DefaultGroups or the route selector.
type Routing struct {
	QueueOff      map[string]int       `json:"queueOff,omitempty"`
	Connections   bool                 `json:"connections,omitempty"`
	RuleGroups    map[string]RuleGroup `json:"ruleGroups,omitempty"`
	DefaultGroups []string             `json:"defaultGroups,omitempty"`
	Notify        bool                 `json:"notify,omitempty"`
	Failover      string               `json:"failover,omitempty"`
	Names         map[string]string    `json:"names"`
	Chains        map[string][]string  `json:"chains"`
}

func (c Config) ValidateQueueOff(off map[string]int, order []string) error {
	for id, slot := range off {
		if c.Groups[id] == nil || slices.Contains(order, id) || slot < 0 || slot > 256 {
			return fmt.Errorf("проверьте отключённые интерфейсы очереди")
		}
	}
	return nil
}

func physicalStep(step string) (string, string) {
	kind, id, ok := strings.Cut(step, ":")
	if ok && (kind == "wifi" || kind == "lan") {
		return id, kind
	}
	return step, ""
}

func (c Config) Migrate(labels map[string]string) Config {
	if c.Routing != nil {
		return c
	}
	c.Rules = slices.Clone(c.Rules)
	groups := map[string][]string{}
	r := &Routing{Names: map[string]string{}, Chains: map[string][]string{}}
	c.Routing = r
	taken := func(id string) bool {
		return c.Exits[id].Type != "" || c.Groups[id] != nil || groups[id] != nil || r.Chains[id] != nil
	}
	next := func(prefix string) string {
		for i := 1; ; i++ {
			id := fmt.Sprintf("%s-%d", prefix, i)
			if !taken(id) {
				return id
			}
		}
	}
	name := func(id string) string {
		if labels[id] != "" {
			return labels[id]
		}
		return id
	}
	physical := 0
	for _, e := range c.Exits {
		if e.Type == "physical" {
			physical++
		}
	}
	ids := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(c.Exits)) {
		e := c.Exits[id]
		r.Names[id] = name(id)
		if e.Type == "physical" {
			if labels[id] == "" {
				r.Names[id] = "Авто · " + id
			}
			r.Names["wifi:"+id] = "Wi-Fi"
			r.Names["lan:"+id] = "LAN"
			if physical > 1 {
				r.Names["wifi:"+id] += " · " + id
				r.Names["lan:"+id] += " · " + id
			}
		}
		steps, _ := c.Chain(id)
		if len(steps) > 1 && c.Exits[steps[1]].WiFiOnly {
			steps[0] = "wifi:" + steps[0]
		}
		key := next("path")
		ids[id] = key
		r.Chains[key] = steps
		r.Names[key] = r.Names[id]
	}
	for group, order := range c.Groups {
		r.Names[group] = name(group)
		for _, id := range order {
			groups[group] = append(groups[group], ids[id])
		}
	}
	single := map[string]string{}
	for i, rule := range c.Rules {
		if c.Exits[rule.Via].Type == "" {
			continue
		}
		id := rule.Via
		if single[id] == "" {
			k := next("group")
			groups[k] = []string{ids[id]}
			r.Names[k] = "Только " + r.Names[id]
			single[id] = k
		}
		c.Rules[i].Via = single[id]
	}
	c.Groups = groups
	return c
}

type Parent struct {
	ID       string
	WiFiOnly bool
}

// Only chains assigned to a group affect the system. One VPN process can
// have only one transport at a time, even across different groups.
func (c Config) Plan() (map[string]Parent, error) {
	r := c.Routing
	if r == nil {
		return nil, nil
	}
	if len(r.Chains) == 0 || len(r.Chains) > 512 || len(c.Groups) > 256 || len(c.Groups["default"]) == 0 {
		return nil, fmt.Errorf("нужны цепочки и непустая группа по умолчанию")
	}
	if err := c.ValidateQueueOff(r.QueueOff, c.DefaultQueue("default")); err != nil {
		return nil, err
	}
	if q := r.DefaultGroups; q != nil {
		if len(q) == 0 || len(c.Groups[q[0]]) == 0 {
			return nil, fmt.Errorf("выберите первую группу для трафика вне правил")
		}
		if err := c.ValidateFallbacks(q[0], q[1:]); err != nil {
			return nil, fmt.Errorf("трафик вне правил — %w", err)
		}
	}
	known := map[string]string{}
	add := func(id, kind string) error {
		n := r.Names[id]
		if known[id] != "" || id == "auto" || n == "" || strings.TrimSpace(n) != n || utf8.RuneCountInString(n) > 80 || strings.IndexFunc(n, unicode.IsControl) >= 0 {
			return fmt.Errorf("проверьте имя и идентификатор %q", id)
		}
		for other, t := range known {
			if kind == t && strings.EqualFold(r.Names[other], n) {
				return fmt.Errorf("повторяется название «%s»", n)
			}
		}
		known[id] = kind
		return nil
	}
	for id, e := range c.Exits {
		if err := add(id, "interface"); err != nil {
			return nil, err
		}
		if e.Type == "physical" {
			for _, prefix := range []string{"wifi:", "lan:"} {
				if err := add(prefix+id, "interface"); err != nil {
					return nil, err
				}
			}
		}
	}
	used := map[string]bool{}
	for g, order := range c.Groups {
		if !identifier.MatchString(g) || len(order) == 0 {
			return nil, fmt.Errorf("пустая или некорректная группа %s", g)
		}
		if err := add(g, "group"); err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, id := range order {
			if seen[id] || len(r.Chains[id]) == 0 {
				return nil, fmt.Errorf("группа «%s» — неизвестная или повторная цепочка %s", r.Names[g], id)
			}
			used[id] = true
			seen[id] = true
		}
	}
	for _, rule := range c.Rules {
		if rule.LocalInterface == "" && !rule.UsesDefaultQueue() && c.Groups[rule.Via] == nil {
			return nil, fmt.Errorf("правило «%s» — выберите группу", rule.Condition())
		}
	}
	pair, err := c.Pair()
	if err != nil {
		return nil, err
	}
	plan := map[string]Parent{}
	owner := map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(r.Chains)) {
		steps := r.Chains[key]
		if !identifier.MatchString(key) || len(steps) == 0 || len(steps) > len(c.Exits) {
			return nil, fmt.Errorf("проверьте цепочку %s", key)
		}
		if err := add(key, "chain"); err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		var prev, medium string
		for i, step := range steps {
			id, kind := physicalStep(step)
			e, ok := c.Exits[id]
			standalone := i == 0 && e.Type == "vpn" && (e.SystemTransport() || len(steps) == 1 && e.Transport == "")
			if !ok || seen[id] || kind != "" && e.Type != "physical" || (i == 0) != (e.Type == "physical") && !standalone {
				return nil, fmt.Errorf("«%s» — сначала физическая сеть, затем VPN без повторов", r.Names[key])
			}
			seen[id] = true
			if i > 0 || standalone && e.SystemTransport() {
				if e.Transport == "" && !e.SystemTransport() || e.HTTPProxy != "" || e.GatewayClient != "" && prev != e.Transport {
					return nil, fmt.Errorf("«%s» — транспорт %s закреплён службой", r.Names[key], r.Names[id])
				}
				if used[key] && (id != pair.ID || key == pair.Selected(c)) {
					p := Parent{prev, medium == "wifi" && e.GatewayClient == ""}
					if old, ok := plan[id]; ok {
						p.WiFiOnly = p.WiFiOnly && old.WiFiOnly
					}
					if old, ok := plan[id]; ok && old.ID != p.ID {
						return nil, fmt.Errorf("«%s» и «%s» задают разные транспорты для %s", r.Names[owner[id]], r.Names[key], r.Names[id])
					}
					plan[id] = p
					owner[id] = key
				}
			}
			prev, medium = id, kind
		}
	}
	if len(known) != len(r.Names) {
		return nil, fmt.Errorf("лишние названия в настройках маршрутизации")
	}
	return plan, nil
}

func (c Config) validateRouting() error {
	plan, err := c.Plan()
	if err != nil {
		return err
	}
	if c.Routing.Failover != "" {
		pair, _ := c.Pair()
		if !c.Health[pair.ID].AutoReconnect {
			return fmt.Errorf("включите автовосстановление для %s или отключите резервирование в группе", c.Routing.Names[pair.ID])
		}
	}
	for id, p := range plan {
		e := c.Exits[id]
		if e.Transport != p.ID || e.WiFiOnly != p.WiFiOnly {
			return fmt.Errorf("транспорт %s расходится с цепочкой", id)
		}
	}
	return nil
}

func (c Config) target(key string, all []Link) (string, []Link) {
	if c.Routing == nil || len(c.Routing.Chains[key]) == 0 {
		return key, all
	}
	steps := c.Routing.Chains[key]
	id, _ := physicalStep(steps[len(steps)-1])
	_, kind := physicalStep(steps[0])
	if kind != "" {
		all = slices.DeleteFunc(slices.Clone(all), func(l Link) bool { return l.Physical && l.WiFi != (kind == "wifi") })
	}
	return id, all
}
