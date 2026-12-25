package main

import (
	"errors"
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
	"net"
	"slices"
	"strings"
)

// Preview uses the gateway's matcher, never the dialer or DNS. A client's last
// selection is an observation only, never authority to extend the server list.
type queuePreview struct {
	ID, Address, App string
}
type queueResult struct {
	Source string   `json:"source"`
	Order  []string `json:"order"`
}

func (c *console) previewQueue(q queuePreview) (queueResult, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out queueResult
	if c.clients == nil {
		return out, errors.New("устройства недоступны")
	}
	r, ok := c.clients.records[q.ID]
	if !ok || r.Removed || r.Blocked {
		return out, errors.New("устройство недоступно")
	}
	addr := strings.TrimSpace(q.Address)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	addr, err := device.Address(addr)
	if err != nil {
		return out, err
	}
	network := "tcp4"
	if strings.HasPrefix(addr, "[") {
		network = "tcp6"
	}
	e := r.profile()
	t, ok := e.effective(c.cfg).selectNetwork(addr, q.App, network)
	if !ok {
		return out, errors.New("доступ закрыт или нет разрешённого выхода")
	}
	if t.LocalInterface != "" {
		return queueResult{"Напрямую с устройства", []string{"@" + t.LocalInterface}}, nil
	}
	out.Order = append([]string{t.Via}, t.FallbackGroups...)
	if step := t.DirectStep; step != nil {
		if t.Via == "" {
			out.Order = nil
		}
		out.Order = slices.Insert(out.Order, step.Position-1, "@"+step.Interface)
	}
	if !t.fallback && !t.inheritQueue {
		out.Source = "Явное правило"
		return out, nil
	}
	out.Source = "Общая очередь"
	if e.queue != nil {
		out.Source = "Очередь устройства"
	}
	if p := c.clients.seen[r.ID]; p.ClientQueue != nil && p.queueRevision == c.cfg.Revision() && r.LocalGroups {
		out.Order = p.ClientQueue
		out.Source = "Последний выбор в клиенте"
	}
	return out, nil
}

func (g *gateway) reportQueue(cfg exits.Config, t grant, custom bool, code int) {
	if g.console == nil || !g.profile.managed || !g.profile.localGroups || code != 0 && code != 403 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.clients == nil {
		return
	}
	id := g.profile.Device
	r, ok := g.clients.records[id]
	if !ok || r.Serial != g.profile.serial || r.Removed || r.Blocked {
		return
	}
	p := g.clients.seen[id]
	p.ClientQueue = nil
	p.queueRevision = ""
	if custom {
		p.ClientQueue = []string{}
		if code == 0 {
			p.ClientQueue = append(append(p.ClientQueue, t.Via), t.FallbackGroups...)
		}
		p.queueRevision = cfg.Revision()
	}
	g.clients.seen[id] = p
}
