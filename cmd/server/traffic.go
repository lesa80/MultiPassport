package main

import (
	"encoding/json"
	"maps"
	"net/http"
	"time"

	"multipassport.local/v2/internal/device"
)

// The existing relay counts successful writes. Only aggregate finished flows
// and sample live ones under the same lock, never on the packet path.
type trafficWindow struct {
	done map[string]device.OutletBytes
}

func (t *trafficWindow) add(e *event, sign int64) {
	id := e.Group
	if id == "" {
		id = e.Exit
	}
	v, ok := t.done[id]
	if !ok || e.Exit == "" {
		return
	}
	v.Down += sign * e.Down
	v.Up += sign * (e.Up - e.retried)
	t.done[id] = v
}

func (h *history) subscribe(id string, session device.Session) *trafficWindow {
	t := &trafficWindow{done: make(map[string]device.OutletBytes)}
	for _, g := range session.Groups {
		t.done[g.ID] = device.OutletBytes{}
	}
	for _, g := range session.Outside {
		t.done[g.ID] = device.OutletBytes{}
	}
	h.Lock()
	defer h.Unlock()
	if h.windows == nil {
		h.windows = make(map[string]*trafficWindow)
	}
	if h.windows[id] != nil {
		return nil
	}
	// Start at zero even for a transfer that predates the subscription.
	for _, e := range h.active {
		if e.Source == id {
			t.add(e, -1)
		}
	}
	h.windows[id] = t
	return t
}

func (h *history) unsubscribe(id string) {
	h.Lock()
	defer h.Unlock()
	delete(h.windows, id)
}

func (h *history) sampleTraffic(id string) map[string]device.OutletBytes {
	h.Lock()
	defer h.Unlock()
	t := trafficWindow{done: maps.Clone(h.windows[id].done)}
	for _, e := range h.active {
		if e.Source == id {
			t.add(e, 1)
		}
	}
	return t.done
}

func (c *console) streamTraffic(w http.ResponseWriter, r *http.Request, actor registration, g *gateway) {
	if r.Method != http.MethodGet || r.Host != device.ServerName || r.Header.Get("Origin") != "" || r.ContentLength != 0 || !actor.LocalGroups {
		http.Error(w, "нет доступа к статистике", 403)
		return
	}
	cfg := c.config()
	session := g.session(cfg)
	if c.history.subscribe(actor.ID, session) == nil {
		http.Error(w, "наблюдение уже запущено", 409)
		return
	}
	defer c.history.unsubscribe(actor.ID)
	c.guard.viewers.Add(1)
	defer c.guard.viewers.Add(-1)
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	ctl := http.NewResponseController(w)
	enc := json.NewEncoder(w)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	start := time.Now()
	revision := cfg.Revision()
	for {
		c.mu.RLock()
		current, ok := c.clients.records[actor.ID]
		c.mu.RUnlock()
		if !ok || current.Serial != actor.Serial || current.Revision != actor.Revision || current.Blocked || current.Removed || c.config().Revision() != revision {
			return
		}
		rows := c.history.sampleTraffic(actor.ID)
		states := c.guard.last.Load()
		if states != nil && time.Since(states.at) < 15*time.Second {
			paused := c.queueHealth.Paused(states.items)
			for id, v := range rows {
				v.State = cfg.OutletState(id, states.items, paused)
				rows[id] = v
			}
		}
		frame := device.OutletSample{Millis: time.Since(start).Milliseconds(), Rows: rows}
		if ctl.SetWriteDeadline(time.Now().Add(6*time.Second)) != nil || enc.Encode(frame) != nil || ctl.Flush() != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}
	}
}
