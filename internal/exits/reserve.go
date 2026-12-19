package exits

import (
	"fmt"
	"maps"
	"slices"
)

// A server leases one peer route. Two alternatives describe the same
// VPN instance, so only one can be used for dialing at a time.
type Pair struct {
	ID, Direct, Via, Primary, Reserve string
}

func (c Config) Pair() (Pair, error) {
	r := c.Routing
	if r == nil || r.Failover == "" {
		return Pair{}, nil
	}
	order := c.Groups[r.Failover]
	if len(order) < 2 {
		return Pair{}, fmt.Errorf("для резервирования нужны две цепочки в начале группы")
	}
	a, b := r.Chains[order[0]], r.Chains[order[1]]
	if len(a) != 2 || len(b) != 3 || a[0] != b[0] || a[1] != b[2] || c.Exits[a[0]].Type != "physical" || c.Exits[b[1]].Type != "vpn" || b[1] == a[1] {
		return Pair{}, fmt.Errorf("сначала укажите сеть → VPN, затем ту же сеть → другой VPN → тот же выход")
	}
	p := Pair{ID: a[1], Direct: a[0], Via: b[1], Primary: order[0], Reserve: order[1]}
	if c.Exits[p.Via].Address == "" && c.Exits[p.Via].AutoLink == "" || c.Exits[p.Via].HTTPProxy != "" {
		return Pair{}, fmt.Errorf("для резервного транспорта нужен туннель с автоматической привязкой или закреплённым адресом")
	}
	e := c.Exits[p.ID]
	if !e.VerifyPeerLog || e.Peer == "" || e.TrayExecutable == "" {
		return Pair{}, fmt.Errorf("для %s нет управляемого маршрута к шлюзу", r.Names[p.ID])
	}
	for group, keys := range c.Groups {
		for i, key := range keys {
			if !slices.Contains(r.Chains[key], p.ID) {
				continue
			}
			if i > 1 || len(keys) < 2 || keys[0] != p.Primary || keys[1] != p.Reserve {
				return Pair{}, fmt.Errorf("в группе «%s» для %s нужна та же пара в начале очереди", r.Names[group], r.Names[p.ID])
			}
		}
	}
	return p, nil
}

func (p Pair) Selected(c Config) string {
	if c.Exits[p.ID].Transport == p.Via {
		return p.Reserve
	}
	return p.Primary
}

// Do not mutate the snapshot used by existing connections.
func (p Pair) Alternate(c Config) Config {
	e := c.Exits[p.ID]
	if e.Transport == p.Via {
		e.Transport = p.Direct
	} else {
		e.Transport = p.Via
	}
	e.WiFiOnly = false
	c.Exits = maps.Clone(c.Exits)
	c.Exits[p.ID] = e
	return c
}
