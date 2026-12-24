package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os/exec"
	"slices"

	"sync"
	"time"

	"multipassport.local/v2/internal/exits"
)

// Netlink notifications are hints only. Always re-read the current state and
// let the normal policy checks and the privileged helper validate the plan.
func watchNetwork(ctx context.Context, changes chan<- time.Time) {
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "ip", "-o", "monitor", "link", "address", "route", "rule")
		pipe, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err == nil {
			lines := bufio.NewScanner(pipe)
			for lines.Scan() {
				select {
				case changes <- time.Now():
				default:
				}
			}
			pipe.Close()
			if lines.Err() != nil {
				cmd.Process.Kill()
			}
			err = cmd.Wait()
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("Монитор сети остановлен (%v), продолжается периодическая сверка", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

const leaseInterval = 15 * time.Second

// A single consumer serializes lease renewals. Bound the debounce window even
// on a noisy host. The VPN socket can appear after the final netlink event.
func scheduleNetwork(ctx context.Context, changes <-chan time.Time, syncRoutes func(time.Time) bool) {
	fastUntil := time.Now().Add(leaseInterval)
	var trigger time.Time
	for ctx.Err() == nil {
		waiting := syncRoutes(trigger)
		delay := leaseInterval
		if waiting {
			delay = 3 * time.Second
			if time.Now().Before(fastUntil) {
				delay = time.Second
			}
		}
		trigger = time.Time{}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		case trigger = <-changes:
			fastUntil = time.Now().Add(leaseInterval)
			select {
			case <-ctx.Done():
				return
			case <-time.After(150 * time.Millisecond):
			}
			select {
			case <-changes:
			default:
			}
		}
	}
}

type recoveryStatus struct {
	Since   int64  `json:"since"`
	Waiting string `json:"waiting,omitempty"`
	Pending bool   `json:"pending,omitempty"`
	Result  *event `json:"result,omitempty"`
}
type routeWatch struct {
	recoveryStatus
	identity, probe string
	lastResponse    int64
	down            time.Time
	cancel          context.CancelFunc
}
type recoveryMonitor struct {
	sync.Mutex
	routes map[string]*routeWatch
	slots  map[exits.SystemRoute]slotStatus
	events []healthEvent
}

func (m *recoveryMonitor) snapshot() any {
	m.Lock()
	defer m.Unlock()
	states := map[string]recoveryStatus{}
	for id, w := range m.routes {
		states[id] = w.recoveryStatus
	}
	return map[string]any{"states": states, "events": slices.Clone(m.events)}
}

func (m *recoveryMonitor) logChange(id, state, message string) {
	log.Printf("Маршрут %s · %s · %s", id, state, message)
	m.events = append(m.events, healthEvent{time.Now().UnixMilli(), id, state, message})
	if len(m.events) > 100 {
		m.events = m.events[1:]
	}
}

type routeSample struct {
	identity, waiting, probe string
	missing, refresh         bool
}

func (n *networkClient) wake() {
	select {
	case n.changes <- time.Now():
	default:
	}
}

// DNS and return routes do not have their own HTTPS target.
type slotStatus struct {
	reason string
	since  time.Time
}

func (m *recoveryMonitor) system(rules []exits.SystemRoute, status networkStatus, failure error) {
	m.Lock()
	defer m.Unlock()
	next := make(map[exits.SystemRoute]slotStatus)
	for i, r := range rules {
		if r.Kind == "gateway" {
			continue
		}
		reason := "Нет ответа помощника"
		if failure != nil {
			reason = failure.Error()
		} else if i < len(status.Rows) {
			reason = status.Rows[i].Waiting
		}
		prior, exists := m.slots[r]
		if exists && prior.reason == reason {
			next[r] = prior
			continue
		}
		now := time.Now()
		id := fmt.Sprintf("%s/%d", r.Kind, i+1)
		if reason != "" {
			if prior.since.IsZero() {
				prior.since = now
			}
			m.logChange(id, "waiting", reason)
			next[r] = slotStatus{reason, prior.since}
		} else {
			msg := "Маршрут подтверждён"
			if !prior.since.IsZero() {
				msg += fmt.Sprintf(" · ожидание %d мс", now.Sub(prior.since).Milliseconds())
			}
			m.logChange(id, "ready", msg)
			next[r] = slotStatus{}
		}
	}
	m.slots = next
}

// Match slots by the exact active order used to build the helper request.
// Several manual gateway entries may belong to the same VPN.
func routeSamples(cfg exits.Config, states []exits.State, status networkStatus, failure error) map[string]routeSample {
	if failure == nil {
		status = status.withDirectPaths(cfg, states)
	}
	samples := map[string]routeSample{}
	for _, s := range states {
		if cfg.Exits[s.ID].Type != "vpn" {
			continue
		}
		reason := s.Error
		missing := reason != "" && !s.Attached
		if missing {
			reason = "Ожидание туннеля · " + reason
		}
		samples[s.ID] = routeSample{fmt.Sprint(s.LinkIndex, s.Devices, s.Path), reason, s.Probe, missing, false}
	}
	for i, r := range cfg.ActiveRoutes() {
		if r.Kind != "gateway" {
			continue
		}
		v, ok := samples[r.Exit]
		if !ok {
			continue
		}
		if failure != nil {
			v.waiting = failure.Error()
		} else if i >= len(status.Rows) {
			v.waiting = "Нет ответа помощника"
		} else {
			row := status.Rows[i]
			v.identity += fmt.Sprint(row)
			if row.DirectDevice != "" && v.waiting == "" {
				v.refresh = true // keep looking for a unique endpoint
			} else if row.Prepared && row.Waiting == "" {
				v.waiting = "Маршрут к последнему шлюзу подготовлен. Ожидание подключения VPN"
			} else if row.Waiting != "" && !v.missing {
				v.waiting = row.Waiting
			}
		}
		samples[r.Exit] = v
	}
	return samples
}

type recoveryProbe func(context.Context, string, string) (event, error)

func (m *recoveryMonitor) observe(ctx context.Context, samples map[string]routeSample, trigger time.Time, check recoveryProbe) bool {
	m.Lock()
	defer m.Unlock()
	if m.routes == nil {
		m.routes = map[string]*routeWatch{}
	}
	for id, w := range m.routes {
		if _, ok := samples[id]; !ok {
			if w.cancel != nil {
				w.cancel()
			}
			delete(m.routes, id)
		}
	}
	waiting := false
	for id, s := range samples {
		old := m.routes[id]
		// A netlink event may precede publication of the TUN descriptor.
		// Retry once after the owner cache expires, then let absent VPNs idle.
		waiting = waiting || s.refresh || s.waiting != "" && (!s.missing || !trigger.IsZero())
		if old != nil && old.Waiting == s.waiting && old.identity == s.identity && old.probe == s.probe {
			continue
		}
		if old != nil && old.cancel != nil {
			old.cancel()
		}
		now := time.Now()
		w := &routeWatch{identity: s.identity, probe: s.probe, recoveryStatus: recoveryStatus{Since: now.UnixMilli(), Waiting: s.waiting}}
		if old != nil && old.probe == s.probe {
			// A gateway can disappear between two scheduled health samples.
			// Keep only evidence of a response, never report an old route as live.
			w.lastResponse = old.lastResponse
		}
		m.routes[id] = w
		if s.waiting != "" {
			w.down = now
			if old != nil && !old.down.IsZero() {
				w.down = old.down
			}
			if old == nil || old.Waiting != s.waiting {
				m.logChange(id, "waiting", s.waiting)
			}
			continue
		}
		msg := "Маршрут подтверждён"
		if old != nil && !old.down.IsZero() {
			msg += fmt.Sprintf(" · ожидание %d мс", now.Sub(old.down).Milliseconds())
		}
		if !trigger.IsZero() {
			msg += fmt.Sprintf(" · от события сети %d мс", now.Sub(trigger).Milliseconds())
		}
		m.logChange(id, "ready", msg)
		// No unsolicited requests on ordinary startup or periodic renewal.
		if old == nil || s.probe == "" || id == "auto" || (old.Waiting == "" && old.identity == s.identity) {
			continue
		}
		job, cancel := context.WithCancel(ctx)
		w.cancel = cancel
		w.Pending = true
		go m.verify(job, id, w, check)
	}
	return waiting
}

// A tunnel can publish its resolver before its upstream is reachable.
// Retry only timeouts on that same exit. Bound both traffic and elapsed time.
func recoveryDelay(result event, attempt int, elapsed time.Duration) time.Duration {
	if result.DNSTimeout && result.Error != "" {
		if elapsed >= 30*time.Second || attempt >= 8 {
			return 0
		}
		return 500 * time.Millisecond
	}
	if attempt < 3 && (result.Error != "" || result.Status >= 500) {
		return time.Duration(attempt*2) * time.Second
	}
	return 0
}

func (m *recoveryMonitor) verify(ctx context.Context, id string, w *routeWatch, check recoveryProbe) {
	defer w.cancel()
	began := time.Now()
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			return
		}
		result, err := check(ctx, id, w.probe)
		if err != nil {
			result.Error = err.Error()
			result.End = time.Now().UnixMilli()
		}
		m.Lock()
		if m.routes[id] != w || ctx.Err() != nil {
			m.Unlock()
			return
		}
		// Never log URLs, redirect destinations or the helper's endpoint identity.
		message := fmt.Sprintf("Сайт · HTTP %d", result.Status)
		if result.Error != "" {
			message = "Сайт не ответил"
			if result.DNSTimeout {
				message = "DNS не ответил"
			}
		}
		delay := recoveryDelay(result, attempt, time.Since(began))
		again := delay > 0
		if again {
			message += " · повторная проверка"
		}
		m.logChange(id, "probe", fmt.Sprintf("%s · %d мс после подтверждения", message, time.Now().UnixMilli()-w.Since))
		w.Pending = again
		w.Result = &result
		if result.Exit == id && result.Error == "" && result.Status >= 100 && result.Status < 600 {
			w.lastResponse = time.Now().UnixMilli()
		}
		m.Unlock()
		if !again {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
