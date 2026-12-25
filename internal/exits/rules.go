package exits

import (
	"fmt"
	"multipassport.local/v2/internal/device"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Automatic selection is opt-in. Explicit queues keep their original meaning.
type Rule struct {
	RuleGroup      string             `json:"ruleGroup,omitempty"`
	DirectStep     *device.DirectStep `json:"directStep,omitempty"`
	LocalInterface string             `json:"localInterface,omitempty"`
	AppMatch       *device.AppMatch   `json:"appMatch,omitempty"`
	Protocol       string             `json:"protocol,omitempty"`
	Device         string             `json:"device,omitempty"`
	App            string             `json:"app,omitempty"`
	Private        bool               `json:"private,omitempty"` // Legacy config only. The device owns this permission.
	Name           string             `json:"name"`
	Match          string             `json:"match"`
	Port           int                `json:"port"`
	Via            string             `json:"via"`
	FallbackGroups []string           `json:"fallbackGroups,omitempty"`
	Disabled       bool               `json:"disabled,omitempty"`
}

// "auto" is reserved and cannot collide with a real group or exit.
// Resolve it only after matching, so exceptions still outrank broader rules.
func (r Rule) UsesDefaultQueue() bool { return r.Via == "auto" }

func (c Config) RuleQueue(r Rule) (string, []string) {
	if r.UsesDefaultQueue() {
		order := c.DefaultQueue("default")
		return order[0], order[1:]
	}
	return r.Via, r.FallbackGroups
}

func (c Config) ValidateFallbacks(via string, fallback []string) error {
	if len(fallback) == 0 {
		return nil
	}
	if c.Groups[via] == nil {
		return fmt.Errorf("для очереди нужна основная группа")
	}
	seen := map[string]bool{via: true}
	for _, id := range fallback {
		if c.Groups[id] == nil {
			return fmt.Errorf("неизвестная резервная группа %q", id)
		}
		if seen[id] {
			return fmt.Errorf("группа %q указана повторно", id)
		}
		seen[id] = true
	}
	return nil
}

func (c Config) validateRules() error {
	if err := c.validateRuleGroups(); err != nil {
		return err
	}
	if len(c.Rules) > 500 {
		return fmt.Errorf("максимум 500 правил")
	}
	if _, ok := c.Exits["auto"]; ok || c.Groups["auto"] != nil {
		return fmt.Errorf("имя auto зарезервировано для правил")
	}
	seen := map[string]string{}
	components := map[string]string{}
	for i, r := range c.Rules {
		m := strings.ToLower(r.Match)
		addr, ipErr := netip.ParseAddr(m)
		if r.Protocol != "" && r.Protocol != "tcp" && r.Protocol != "udp" {
			return fmt.Errorf("неизвестный протокол в правиле %d", i+1)
		}
		prefix, prefixErr := netip.ParsePrefix(m)
		validVia := c.Exits[r.Via].Type != "" || c.Groups[r.Via] != nil
		if r.DirectStep != nil && (!r.DirectStep.Valid(len(r.FallbackGroups)+1) || r.LocalInterface != "" || c.Groups[r.Via] == nil || r.UsesDefaultQueue()) {
			return fmt.Errorf("правило %d — проверьте позицию «Без прокси» и подключения сервера", i+1)
		}
		if r.LocalInterface != "" {
			if !device.ValidLocalInterface(r.LocalInterface) || r.Via != "" || len(r.FallbackGroups) != 0 {
				return fmt.Errorf("правило %d — выберите интерфейс устройства без серверных групп", i+1)
			}
			validVia = true
		}
		if r.UsesDefaultQueue() {
			validVia = len(c.Groups["default"]) > 0
			if len(r.FallbackGroups) > 0 {
				return fmt.Errorf("правило «%s» — у общей очереди не может быть своих резервных групп", r.Condition())
			}
		}
		if len(r.Name) > 200 || r.Port < 0 || r.Port > 65535 || !validVia {
			return fmt.Errorf("правило %d — проверьте имя, порт и выход", i+1)
		}
		if err := c.ValidateFallbacks(r.Via, r.FallbackGroups); err != nil {
			return fmt.Errorf("правило «%s» — %w", r.Condition(), err)
		}
		if m == "" {
			if strings.TrimSpace(r.App) == "" {
				return fmt.Errorf("правило %d — укажите приложение или назначение", i+1)
			}
		} else if !(ipErr == nil && !addr.Is4In6() && addr.Zone() == "" && addr.IsGlobalUnicast()) && !(prefixErr == nil && !prefix.Addr().Is4In6() && prefix == prefix.Masked()) &&
			!gatewayName(m) && !(strings.HasPrefix(m, "*.") && (gatewayName(m[2:]) || dnsLabel.MatchString(m[2:]))) {
			return fmt.Errorf("правило %d — укажите домен, маску, IPv4, IPv6 или адрес сети CIDR", i+1)
		}
		if (r.Device != "" && !device.AppName.MatchString(r.Device)) || (r.App != "" && (!device.AppName.MatchString(r.App) || strings.TrimSpace(r.App) == "")) {
			return fmt.Errorf("правило %d — проверьте устройство и приложение", i+1)
		}
		if r.AppMatch != nil && (r.App == "" || !r.AppMatch.Valid()) {
			return fmt.Errorf("правило %d — проверьте идентификатор приложения и список компонентов", i+1)
		}
		if r.Private && r.Device == "" {
			return fmt.Errorf("правило %d — удалите устаревший параметр private. Доступ задаётся в разделе «Клиенты»", i+1)
		}
		if ipErr == nil {
			m = addr.String()
		} else if prefixErr == nil {
			m = prefix.String()
		}
		if prefixErr == nil && prefix.Bits() == prefix.Addr().BitLen() {
			m = prefix.Addr().String()
		}
		k := fmt.Sprintf("%s/%s/%s:%d", r.Device, r.AppMatch.Key(r.App), m, r.Port) + "/" + r.Protocol
		if !r.Disabled {
			if name, ok := seen[k]; ok {
				return fmt.Errorf("условие дублирует правило «%s»", name)
			}
			seen[k] = r.Condition()
			// Two application rules must not claim the same standalone
			// component at equal priority. A process rule is more specific.
			if app := r.AppMatch; app != nil && app.Kind == "application" {
				ids := slices.Clone(app.Include)
				if !slices.Contains(app.Exclude, app.ID) && !slices.Contains(ids, app.ID) {
					ids = append(ids, app.ID)
				}
				for _, id := range ids {
					key := fmt.Sprintf("%s/%s/%s/%s:%d/%s", r.Device, app.Team, id, m, r.Port, r.Protocol)
					if name, ok := components[key]; ok {
						return fmt.Errorf("компонент %s уже указан в правиле «%s»", id, name)
					}
					components[key] = r.Condition()
				}
			}
		}
	}
	return nil
}

// Compare matching rules within a scope. Keep the tiers in sync with conditions.mjs.
func (r Rule) Priority() int {
	specificity := 256
	if strings.HasPrefix(r.Match, "*.") {
		specificity = strings.Count(r.Match, ".")
	} else if network, err := netip.ParsePrefix(r.Match); err == nil {
		specificity = network.Bits()
		if specificity == network.Addr().BitLen() {
			specificity = 256
		}
	}
	// Even a /0 is an address constraint. App + address beats address alone.
	if r.Match == "" {
		specificity = -1
	} else if r.App != "" {
		specificity += 257
	}
	n := specificity * 10
	if r.App != "" {
		n += 2 * r.AppMatch.Rank()
	}
	if r.Port != 0 {
		n++
	}
	if r.Protocol != "" {
		return 2*n + 1
	}
	return 2 * n
}

func (r Rule) Condition() string {
	s := strings.ToLower(r.Match)
	if s == "" {
		s = "Любой адрес"
	}
	if r.Port != 0 {
		s = net.JoinHostPort(s, fmt.Sprint(r.Port))
	}
	if r.App != "" {
		s += " · " + r.App
	}
	if r.Protocol != "" {
		s += " · " + strings.ToUpper(r.Protocol)
	}
	return s
}

func (r Rule) Target() device.Target {
	label := r.Name
	if strings.TrimSpace(label) == "" {
		label = r.Condition()
	}
	host := strings.ToLower(r.Match)
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	}
	return device.Target{DirectStep: r.DirectStep, DirectLast: r.DirectStep != nil && r.DirectStep.Position == len(r.FallbackGroups)+2, LocalInterface: r.LocalInterface, AppMatch: r.AppMatch, Protocol: r.Protocol, Address: net.JoinHostPort(host, fmt.Sprint(r.Port)), Rule: label}
}

// Build a copy so neither the saved order nor concurrent readers are affected.
func (c Config) Ordered(scope string) []Rule {
	var rules []Rule
	for _, r := range c.Rules {
		if !r.Disabled && r.Device == scope {
			rules = append(rules, r)
		}
	}
	slices.SortStableFunc(rules, func(a, b Rule) int { return b.Priority() - a.Priority() })
	return rules
}

func (c Config) Select(via, target string) (string, string) {
	order, condition := c.SelectQueue(via, target)
	return order[0], condition
}

func (c Config) SelectQueue(via, target string) ([]string, string) {
	q, condition, _ := c.SelectRoute(via, target)
	return q, condition
}

// DefaultQueue preserves the original binding until a global order is configured.
func (c Config) DefaultQueue(original string) []string {
	if c.Routing != nil && len(c.Routing.DefaultGroups) > 0 {
		return slices.Clone(c.Routing.DefaultGroups)
	}
	return []string{original}
}

// The boolean enables first-response checks for the shared queue, including explicit opt-ins.
func (c Config) SelectRoute(via, target string) ([]string, string, bool) {
	if via != "auto" {
		return []string{via}, "", false
	}
	host, port, _ := net.SplitHostPort(target)
	target = net.JoinHostPort(strings.ToLower(strings.TrimSuffix(host, ".")), port)
	for _, r := range c.Ordered("") {
		if r.LocalInterface == "" && r.Protocol != "udp" && r.App == "" && r.Target().Matches(target) {
			first, rest := c.RuleQueue(r)
			return append([]string{first}, rest...), r.Condition(), r.UsesDefaultQueue()
		}
	}
	return c.DefaultQueue("default"), "По умолчанию", true
}
