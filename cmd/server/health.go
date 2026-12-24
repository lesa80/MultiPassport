package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"multipassport.local/v2/internal/diagnostic"
	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/vpn"
)

type healthStatus struct {
	State     string `json:"state"`
	Message   string `json:"message"`
	Checked   int64  `json:"checked"`
	Failures  int    `json:"failures"`
	Attempts  int    `json:"attempts"`
	RetryAt   int64  `json:"retryAt,omitempty"`
	revision  string
	next      time.Time
	busy      bool
	manual    bool
	triedMenu bool
}
type healthEvent struct {
	Time    int64  `json:"time"`
	ID      string `json:"id"`
	State   string `json:"state"`
	Message string `json:"message"`
}
type healthMonitor struct {
	mu     sync.Mutex
	states map[string]healthStatus
	events []healthEvent
}

func (m *healthMonitor) snapshot(cfg exits.Config) any {
	m.mu.Lock()
	defer m.mu.Unlock()
	states := map[string]healthStatus{}
	for id := range cfg.Health {
		if s, ok := m.states[id]; ok {
			states[id] = s
		}
	}
	return map[string]any{"states": states, "events": slices.Clone(m.events)}
}

func (m *healthMonitor) publish(id string, s healthStatus, done bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.states[id]
	s.busy = !done
	if s.State != old.State || s.Failures != old.Failures || s.Message != old.Message && s.State != "ok" {
		log.Printf("VPN %s · %s · %s", id, s.State, s.Message)
		m.events = append(m.events, healthEvent{time.Now().UnixMilli(), id, s.State, s.Message})
		if len(m.events) > 50 {
			m.events = m.events[1:]
		}
	}
	m.states[id] = s
}

// No proxy groups, system resolver, redirects or connection reuse. Any
// authenticated HTTPS response (even HTTP 403) proves network reachability.
func healthRequest(ctx context.Context, cfg exits.Config, id, raw string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout()+4*time.Second)
	defer cancel()
	req, err := diagnostic.NewRequest(ctx, http.MethodHead, raw)
	if err != nil {
		return "", err
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		conn, _, err := cfg.Connect(ctx, id, addr)
		return conn, err
	}}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	return fmt.Sprintf("%s · HTTP %d", req.URL.Hostname(), resp.StatusCode), nil
}

type checkSite func(string) (string, error)

func measure(p exits.HealthPolicy, primary string, check checkSite) (string, string) {
	msg, err := check(primary)
	if err == nil {
		return "ok", msg
	}
	if p.ConfirmURL != "" {
		other, second := check(p.ConfirmURL)
		if second == nil {
			return "partial", fmt.Sprintf("%s · %v. %s", primary, err, other)
		}
		err = fmt.Errorf("%s · %v. %s · %v", primary, err, p.ConfirmURL, second)
	}
	return "failed", err.Error()
}

const recoveryLimit = 2

func (s *healthStatus) record(now time.Time, p exits.HealthPolicy, state, msg string) bool {
	s.State, s.Message, s.Checked = state, msg, now.UnixMilli()
	s.next = now.Add(time.Duration(p.Interval) * time.Second)
	if state != "failed" {
		s.Failures = 0
		if state == "inactive" {
			s.triedMenu = false
		}
		if state == "ok" || state == "partial" {
			s.Attempts = 0
			s.triedMenu = false
		}
		return false
	}
	s.Failures++
	if !p.AutoReconnect || s.Failures < p.Threshold {
		return false
	}
	if s.Attempts >= recoveryLimit {
		s.State = "paused"
		return false
	}
	if s.RetryAt > now.UnixMilli() {
		s.State = "cooldown"
		return false
	}
	return true
}

// A successful route probe between scheduled checks breaks the failure
// streak even if the socket is gone again at the next sampling instant.
func (m *recoveryMonitor) breakStreak(id, probe string, s *healthStatus) bool {
	m.Lock()
	defer m.Unlock()
	w := m.routes[id]
	if w == nil || w.probe != probe || w.lastResponse <= s.Checked {
		return false
	}
	s.Failures = 0
	s.Attempts = 0
	s.triedMenu = false
	return true
}

func (s healthStatus) secondLevel() bool {
	return s.Attempts == 1 && s.triedMenu && s.State == "failed"
}

func (c *console) runHealth(ctx context.Context) {
	var workers sync.WaitGroup
	defer workers.Wait()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	m := &c.health
	m.mu.Lock()
	m.states = map[string]healthStatus{}
	m.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			cfg := c.config()
			revision := cfg.Revision()
			m.mu.Lock()
			for id, st := range m.states {
				if _, enabled := cfg.Health[id]; !enabled && !st.busy {
					delete(m.states, id)
				}
			}
			for id := range cfg.Health {
				s := m.states[id]
				if s.busy {
					continue
				}
				if s.revision != revision {
					s.next = time.Time{}
					s.Failures = 0
					s.revision = revision
					s.triedMenu = false
					s.manual = false
				}
				if now.Before(s.next) {
					continue
				}
				s.busy = true
				m.states[id] = s
				workers.Add(1)
				go func() { defer workers.Done(); c.healthCycle(ctx, cfg, id, s) }()
			}
			m.mu.Unlock()
		}
	}
}

// A parent route failure must not restart its child. Only a live client
// with a valid underlay can recover a missing TUN or outer socket.
func desktopPathLost(ctx context.Context, cfg exits.Config, id string, err error) bool {
	e := cfg.Exits[id]
	if !exits.LostTunnel(err) || !e.SystemTransport() || cfg.Preflight(ctx, id) != nil {
		return false
	}
	t, lookup := vpnTray(cfg, id)
	if lookup != nil {
		return false
	}
	action, _, lookup := t.Action()
	return lookup == nil && action == "disconnect"
}

func (c *console) healthCycle(ctx context.Context, cfg exits.Config, id string, s healthStatus) {
	p := cfg.Health[id]
	defer func() { c.health.publish(id, s, true) }()
	if s.manual {
		c.manualReturn(ctx, cfg, id, &s)
		return
	}
	pair, _ := cfg.Pair()
	canSwitch := pair.ID == id && pair.Selected(cfg) == pair.Primary
	verify := func() error { return verifyVPN(ctx, cfg, id) }
	probe := func() (string, string) { return checkVPN(ctx, cfg, id) }
	sample := func() (string, string) {
		check, cancel := context.WithTimeout(ctx, cfg.Timeout())
		report, err := c.queueHealth.Monitor(check, cfg, id)
		cancel()
		if err != nil {
			// An attached peer may lose its direct route while the VPN client
			// remains connected. Never activate a manually stopped client.
			if desktopPathLost(ctx, cfg, id, err) {
				// Ask the existing helper to rediscover the direct gateway first.
				select {
				case c.network.changes <- time.Now():
				default:
				}
				return "failed", err.Error()
			}
			if canSwitch && errors.Is(err, exits.ErrPeerRoute) {
				return "failed", err.Error()
			}
			return "inactive", err.Error()
		}
		state, msg := probe()
		if ctx.Err() == nil && (state != "failed" || p.ConfirmURL != "") && c.config().Revision() == s.revision {
			report(state == "ok" || state == "partial")
		}
		return state, msg
	}
	state, msg := sample()
	c.recovery.breakStreak(id, cfg.Exits[id].Probe, &s)
	if !s.record(time.Now(), p, state, msg) || ctx.Err() != nil {
		return
	}
	lock, err := vpnLock()
	if err != nil {
		s.State = "blocked"
		s.Message = err.Error()
		return
	}
	defer lock.Close()
	if c.config().Revision() != s.revision {
		s.State = "pending"
		s.Message = "Настройки изменились"
		return
	}
	var t vpn.Tray
	if canSwitch {
		t, err = vpnTray(cfg, id)
	} else {
		t, err = recoveryTray(ctx, cfg, id)
	}
	if err != nil {
		s.State = "blocked"
		s.Message = err.Error()
		return
	}
	// A manual disconnect, a network change or a recovered link while waiting
	// for the desktop menu cancels this attempt.
	state, msg = sample()
	if state != "failed" {
		s.record(time.Now(), p, state, msg)
		return
	}
	if err = verify(); err != nil && !(canSwitch && errors.Is(err, exits.ErrPeerRoute)) && !desktopPathLost(ctx, cfg, id, err) {
		s.record(time.Now(), p, "inactive", err.Error())
		return
	}
	if ctx.Err() != nil || c.config().Revision() != s.revision {
		return
	}
	if cfg.Exits[id].SystemTransport() {
		grant, loadErr := c.loadDesktop(id)
		changed := grant.Client.Unit != "" && (grant.Client.Unit != cfg.Exits[id].Service || !grant.Client.Valid())
		if loadErr != nil || grant.Paused || changed || !c.desktopCurrent(id, s.revision) {
			s.State, s.Message = "blocked", "Восстановление приостановлено. Проверьте запуск и привязку клиента"
			return
		}
	}
	if err := checkChildren(cfg, id, exits.Exit.WaitDisconnected); err != nil {
		s.State = "blocked"
		s.Message = err.Error()
		return
	}
	if canSwitch {
		c.tryTransport(ctx, cfg, pair, &s, t)
		return
	}
	if c.recovery.breakStreak(id, cfg.Exits[id].Probe, &s) {
		s.record(time.Now(), p, "pending", "Маршрут ответил во время проверки. Переподключение отменено")
		return
	}
	var grant desktopPolicy
	service := false
	if s.secondLevel() {
		grant, service = c.recoveryPermission(cfg, id)
	}
	s.Attempts++
	s.State = "recovering"
	s.Message = fmt.Sprintf("Попытка %d из %d после %d сбоев · %s", s.Attempts, recoveryLimit, s.Failures, msg)
	label := "После переподключения"
	if service {
		s.State = "serviceRestart"
		s.Message = "Переподключение не помогло. Перезапускаем службу " + grant.Client.Unit
		label = "После перезапуска службы"
		c.health.publish(id, s, false)
		err = c.recoverService(ctx, cfg, id, grant)
	} else {
		c.health.publish(id, s, false)
		err = restartMenu(t, cfg.Exits[id].WaitDisconnected, verify, waitForVPN, func() { s.triedMenu = true })
	}
	s.RetryAt = time.Now().Add(time.Duration(p.Cooldown) * time.Second).UnixMilli()
	if err != nil {
		s.record(time.Now(), p, "recoveryError", err.Error())
		return
	}
	state, msg = sample()
	s.Failures = 0
	s.record(time.Now(), p, state, label+" · "+msg)
}

func checkChildren(cfg exits.Config, id string, down func(exits.Exit) error) error {
	for other, e := range cfg.Exits {
		if e.Transport == id && down(e) != nil {
			return fmt.Errorf("используется как транспорт для %s", other)
		}
	}
	return nil
}
func recoveryTray(ctx context.Context, cfg exits.Config, id string) (vpn.Tray, error) {
	if err := checkChildren(cfg, id, exits.Exit.WaitDisconnected); err != nil {
		return vpn.Tray{}, err
	}
	check, cancel := context.WithTimeout(ctx, cfg.Timeout())
	defer cancel()
	if err := cfg.Preflight(check, id); err != nil {
		return vpn.Tray{}, err
	}
	return vpnTray(cfg, id)
}

func vpnTray(cfg exits.Config, id string) (vpn.Tray, error) {
	e := cfg.Exits[id]
	if e.SystemTransport() && e.Service != "" && e.AutoLink == "unit:"+e.Service {
		return vpn.FindForUnit(e.Service)
	}
	return vpn.Find(e.TrayExecutable)
}

type vpnMenu interface {
	Action() (string, int, error)
	Set(bool) error
	DisconnectActive() error
}

func waitForVPN(limit time.Duration, check func() error) error {
	end := time.Now().Add(limit)
	for {
		err := check()
		if err == nil || time.Now().After(end) {
			return err
		}
		time.Sleep(time.Second)
	}
}

// After requesting a disconnect, always attempt to restore the original
// connection, even on timeout or graceful shutdown. Never start an idle VPN.
func restartVPN(t vpnMenu, down, up func() error, wait func(time.Duration, func() error) error) error {
	return restartMenu(t, down, up, wait, func() {})
}
func restartMenu(t vpnMenu, down, up func() error, wait func(time.Duration, func() error) error, accepted func()) error {
	action, _, err := t.Action()
	if err != nil {
		return err
	}
	if action != "disconnect" {
		return errors.New("клиент не подключён, пропуск")
	}
	if err = t.DisconnectActive(); err != nil {
		return err
	}
	disconnected := wait(15*time.Second, func() error {
		a, _, e := t.Action()
		if e != nil {
			return e
		}
		if a != "connect" {
			return errors.New("клиент ещё подключён")
		}
		return down()
	})
	// A tray can be temporarily unavailable while its state changes.
	if err = wait(8*time.Second, func() error { return t.Set(true) }); err != nil {
		return errors.Join(disconnected, err)
	}
	accepted()
	connected := wait(35*time.Second, func() error {
		a, _, e := t.Action()
		if e != nil {
			return e
		}
		if a != "disconnect" {
			return errors.New("ожидание подключения")
		}
		return up()
	})
	return errors.Join(disconnected, connected)
}
