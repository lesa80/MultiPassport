package device

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func ValidLocalInterface(v string) bool { return v == "auto" || v == "wifi" || v == "ethernet" }

func (s Session) HasLocalRules() bool {
	return slices.ContainsFunc(s.Targets, func(t Target) bool { return t.LocalInterface != "" || t.DirectStep != nil })
}

// Explicit routes are independent of the user's group switches.
func (s Session) LocalRule(target, app, network string, off []string) (Target, bool) {
	return s.localRule(target, app, network, off, nil)
}
func (s Session) localRule(target, app, network string, off []string, id *AppIdentity) (Target, bool) {
	index, protected := SelectRule(s.Targets, func(t Target) Target { return t }, target, app, network, id)
	if index < 0 || !protected && !PublicAllowed(target, network, s.PublicTCP, s.Settings) {
		return Target{}, false
	}
	t := s.Targets[index]
	return t, t.LocalInterface != "" || t.Primary != "" && slices.Contains(off, t.Primary) && slices.ContainsFunc(s.Groups, func(g Group) bool { return g.ID == t.Primary })
}

type groupSelection struct {
	Queue       []string          `json:"queue"` // nil inherits the server order; [] means rules only
	QueueChange string            `json:"queueChange"`
	Disabled    []string          `json:"disabled"`
	Changes     map[string]string `json:"changes"`
}

func (s *groupSelection) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '[' {
		return json.Unmarshal(data, &s.Disabled)
	}
	type selection groupSelection
	return json.Unmarshal(data, (*selection)(s))
}

func readSelections(dir string) (map[string]groupSelection, error) {
	if dir == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, "group-switches.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var values map[string]groupSelection
	if err != nil || json.Unmarshal(data, &values) != nil {
		return nil, errors.New("не удалось прочитать выбор групп")
	}
	return values, nil
}

func (s Session) Disabled(dir string) ([]string, error) {
	selection, err := s.selection(dir)
	return s.disabled(selection), err
}

func (s Session) selection(dir string) (groupSelection, error) {
	if len(s.Groups) == 0 {
		return groupSelection{}, nil
	}
	values, err := readSelections(dir)
	return values[s.Revision], err
}

func (s Session) disabled(selection groupSelection) []string {
	var off []string
	for _, group := range s.Groups {
		if slices.Contains(selection.Disabled, group.ID) {
			off = append(off, group.ID)
		}
	}
	return off
}

// Indices are scoped to the same rule revision as the authenticated session.
func (s Session) skips(off []string) string {
	var ids []string
	for i, g := range s.Groups {
		if slices.Contains(off, g.ID) {
			ids = append(ids, strconv.Itoa(i))
		}
	}
	if len(ids) == 0 {
		return ""
	}
	return s.RulesRevision + ":" + strings.Join(ids, ",")
}

func (s Session) indices(raw string) ([]string, error) {
	revision, indices, ok := strings.Cut(raw, ":")
	if !ok || revision == "" || revision != s.RulesRevision || len(s.Groups) == 0 {
		return nil, errors.New("обновите список групп")
	}
	var result []string
	for _, v := range strings.Split(indices, ",") {
		i, err := strconv.Atoi(v)
		if err != nil || strconv.Itoa(i) != v || i < 0 || i >= len(s.Groups) || slices.Contains(result, s.Groups[i].ID) {
			return nil, errors.New("неверный список групп")
		}
		result = append(result, s.Groups[i].ID)
	}
	return result, nil
}

func (s Session) Exclusions(raw string) (map[string]bool, error) {
	ids, err := s.indices(raw)
	if err != nil {
		return nil, err
	}
	result := map[string]bool{}
	for _, id := range ids {
		result[id] = true
	}
	return result, nil
}

// Older servers authorize only the default order. An explicitly empty
// permission list must never fall back to that order.
func (s Session) queueGroups() []string {
	if s.QueueGroups != nil {
		return s.QueueGroups
	}
	return s.DefaultQueue
}

func (s Session) hasQueue() bool {
	return s.QueueGroups != nil || len(s.DefaultQueue) > 0
}

// ClientQueue validates the device's order against this session's permissions.
func (s Session) ClientQueue(raw string) ([]string, error) {
	if !s.hasQueue() || s.RulesRevision == "" {
		return nil, errors.New("выбор очереди недоступен")
	}
	if raw == s.RulesRevision+":-" {
		return []string{}, nil
	}
	ids, err := s.indices(raw)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if !slices.Contains(s.queueGroups(), id) {
			return nil, errors.New("группа доступна только для правил")
		}
	}
	return ids, nil
}

func (s Session) order(selection groupSelection) []string {
	if selection.Queue == nil {
		return s.DefaultQueue
	}
	var ids []string
	for _, id := range selection.Queue {
		if slices.Contains(s.queueGroups(), id) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s Session) queueHeader(selection groupSelection) string {
	if !s.hasQueue() || selection.Queue == nil {
		return ""
	}
	var indices []string
	for _, id := range s.order(selection) {
		if i := slices.IndexFunc(s.Groups, func(g Group) bool { return g.ID == id }); i >= 0 {
			indices = append(indices, strconv.Itoa(i))
		}
	}
	if len(indices) == 0 {
		return s.RulesRevision + ":-"
	}
	return s.RulesRevision + ":" + strings.Join(indices, ",")
}

// A deliberately empty queue or a local bypass is not a TUN failure.
func (s Session) HealthCheck(dir string) (bool, func(string) bool, error) {
	selection, err := s.selection(dir)
	if err != nil {
		return false, nil, err
	}
	off := s.disabled(selection)
	available := !s.hasQueue() || slices.ContainsFunc(s.order(selection), func(id string) bool { return !slices.Contains(off, id) })
	return len(off) > 0, func(addr string) bool {
		t, local := s.LocalRule(addr, "mpcapture", "tcp4", off)
		return !local && (t.Primary != "" || available)
	}, nil
}

func (c Client) OpenSelected(ctx context.Context, s Session, dir, raw, app, network string) (net.Conn, Decision, error) {
	selection, err := s.selection(dir)
	if err != nil {
		return nil, Decision{Target: raw, App: app, Network: network, Revision: s.Revision}, err
	}
	return c.openSelected(ctx, s, selection, raw, app, network)
}

func (c Client) openSelected(ctx context.Context, s Session, selection groupSelection, raw, app, network string) (net.Conn, Decision, error) {
	off := s.disabled(selection)
	d := Decision{Target: raw, App: app, Network: network, Revision: s.Revision}
	target, err := Address(raw)
	if err != nil || !ValidNetwork(network) {
		return nil, d, errors.New("некорректное назначение")
	}
	t, ok := s.localRule(target, app, network, off, c.identity)
	if t.DirectStep != nil {
		return c.openMixed(ctx, s, t, d, target, nil)
	}
	if ok {
		if t.Primary != "" {
			d.Groups = []string{t.Primary}
		}
		d.Target = target
		d.Rule = t.Rule
		d.Exit = "local"
		if t.LocalInterface != "" && !ValidLocalInterface(t.LocalInterface) {
			return nil, d, errors.New("неизвестный интерфейс устройства")
		}
		local := c.DialLocal
		if local == nil {
			local = dialLocal
		}
		return local(ctx, d, s.AllowPrivate && !t.AppOnly(), t.LocalInterface)
	}
	// Older gateways reject unknown X-Mp headers.
	if !s.AppIdentities {
		c.identity = nil
	}
	c.skip = s.skips(off)
	c.queue = s.queueHeader(selection)
	c.askFamily = c.DNSCache != nil && s.DNSFamily && network[3] == '4' && (s.Settings == nil || !s.Settings.IPv6)
	host, _, _ := net.SplitHostPort(target)
	// Apps may reuse an old synthetic A even after a negative DNS reply.
	// Never short-circuit an explicit rule, including app-specific exits.
	if c.askFamily && c.DNSCache.noA(host, s, func() (groupSelection, error) { return selection, nil }) {
		idx, protected := SelectRule(s.Targets, func(t Target) Target { return t }, target, app, network, c.identity)
		if idx < 0 && !protected {
			return nil, d, errIPv6Only
		}
	}
	conn, decision, err := c.OpenNetwork(ctx, s.Revision, raw, app, network)
	if c.askFamily {
		if errors.Is(err, errIPv6Only) && ctx.Err() == nil {
			c.DNSCache.remember(host, s, selection, time.Now())
		} else if err == nil {
			c.DNSCache.forget(host)
		}
	}
	return conn, decision, err
}
