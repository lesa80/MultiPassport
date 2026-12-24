package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/vpn"
)

// This machine's grants are deliberately not part of the portable exits file.
type desktopPolicy struct {
	Client       vpn.Desktop
	SkipService  bool `json:"SkipService,omitempty"`
	Auto, Paused bool
	Attempts     int
	Next         int64
}
type desktopMonitor struct {
	lookup func(string) (vpn.Desktop, vpnMenu, error)
	mu     sync.Mutex
	states map[string]managedStatus
	stable map[string]time.Time
}

func (d *desktopMonitor) discover(unit string) (vpn.Desktop, vpnMenu, error) {
	if d.lookup != nil {
		return d.lookup(unit)
	}
	return vpn.Discover(unit)
}

func (d *desktopMonitor) publish(s managedStatus) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.states == nil {
		d.states = map[string]managedStatus{}
		d.stable = map[string]time.Time{}
	}
	prev := d.states[s.ID]
	if s.Phase != prev.Phase || s.Unit != prev.Unit {
		s.Since = time.Now().Unix()
		delete(d.stable, s.ID)
		log.Printf("VPN %s · %s", s.ID, s.Phase)
	} else {
		s.Since = prev.Since
	}
	d.states[s.ID] = s
}

func (c *console) desktopPath(id string) string {
	return filepath.Join(filepath.Dir(c.path), fmt.Sprintf("desktop-%x.json", sha256.Sum256([]byte(id))))
}
func (c *console) loadDesktop(id string) (p desktopPolicy, err error) {
	b, err := os.ReadFile(c.desktopPath(id))
	if os.IsNotExist(err) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	err = json.Unmarshal(b, &p)
	if err != nil || p.Client.Unit == "" || p.Client.Launcher == "" || p.Client.Binary == "" {
		return desktopPolicy{}, errors.New("проверьте локальную привязку клиента")
	}
	return p, nil
}
func (c *console) saveDesktop(id string, p desktopPolicy) error {
	path := c.desktopPath(id)
	f, err := os.CreateTemp(filepath.Dir(path), ".desktop-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(p)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func desktopEligible(cfg exits.Config, id string, b managedBinding) bool {
	e := cfg.Exits[id]
	if id == "" || id == b.ID || e.Service == "" || e.Service == b.Unit || !e.SystemTransport() || e.AutoLink != "unit:"+e.Service || e.Transport == "" {
		return false
	}
	for other, v := range cfg.Exits {
		if other != id && v.Service == e.Service {
			return false
		}
	}
	return true
}

func (c *console) desktopSnapshot(cfg exits.Config) map[string]managedStatus {
	b := managedRegistration(cfg)
	c.desktop.mu.Lock()
	defer c.desktop.mu.Unlock()
	out := map[string]managedStatus{}
	for id, s := range c.desktop.states {
		if desktopEligible(cfg, id, b) && cfg.Exits[id].Service == s.Unit {
			s.ServiceAllowed = serviceGranted(id, s.Unit)
			if s.ServiceAllowed {
				_, s.ServiceRecovery = c.recoveryPermission(cfg, id)
			}
			out[id] = s
		}
	}
	return out
}

func (p desktopPolicy) due(now int64) bool {
	return p.Auto && !p.Paused && p.Attempts < recoveryLimit && now >= p.Next
}

func (c *console) runDesktop(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		cfg := c.config()
		b := managedRegistration(cfg)
		for id := range cfg.Exits {
			if ctx.Err() != nil {
				return
			}
			if !desktopEligible(cfg, id, b) {
				continue
			}
			_, _ = c.desktopStep(ctx, id, "poll", cfg.Revision())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (c *console) desktopCurrent(id, rev string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.trial == nil && c.network.pending == nil && c.cfg.Revision() == rev && desktopEligible(c.cfg, id, managedRegistration(c.cfg))
}

func (c *console) desktopStep(ctx context.Context, id, action, rev string) (*managedStatus, error) {
	cfg := c.config()
	if !c.desktopCurrent(id, rev) || cfg.Revision() != rev {
		return nil, errors.New("обновите панель и проверьте привязку службы")
	}
	e := cfg.Exits[id]
	p, err := c.loadDesktop(id)
	initial := p
	st := managedStatus{ID: id, Unit: e.Service, Desktop: true, Phase: "unavailable"}
	fail := func(msg string) (*managedStatus, error) {
		st.Issue = msg
		c.desktop.publish(st)
		return nil, errors.New(msg)
	}
	if err != nil {
		return fail("Не удалось прочитать параметры запуска")
	}
	st.Auto = p.Auto
	st.Paused = p.Paused
	// Revoking a grant must also work if the client was removed.
	if action == "skipService" || action == "allowService" {
		lock, err := vpnLock()
		if err != nil {
			return nil, err
		}
		defer lock.Close()
		if cur, err := c.loadDesktop(id); err != nil || cur != p || !c.desktopCurrent(id, rev) || p.Client.Unit != e.Service {
			return nil, errors.New("привязка изменилась")
		}
		p.SkipService = action == "skipService"
		if !p.SkipService && (!serviceGranted(id, e.Service) || !serviceEligible(cfg, id, p, managedRegistration(cfg)) || !p.Client.Valid()) {
			return nil, errors.New("проверьте разрешение, автозапуск и проверку сайтов")
		}
		if err = c.saveDesktop(id, p); err != nil {
			return nil, err
		}
		st := c.desktopSnapshot(cfg)[id]
		return &st, nil
	}
	if action == "disable" && p.Auto {
		lock, err := vpnLock()
		if err != nil {
			return nil, err
		}
		defer lock.Close()
		if current, err := c.loadDesktop(id); err != nil || current != p || !c.desktopCurrent(id, rev) {
			return nil, errors.New("профиль изменён")
		}
		p.Auto = false
		if err := c.saveDesktop(id, p); err != nil {
			return nil, err
		}
		c.desktop.mu.Lock()
		defer c.desktop.mu.Unlock()
		if prev, ok := c.desktop.states[id]; ok {
			st = prev
		}
		st.Auto = false
		st.Wanted = st.Running
		if c.desktop.states != nil {
			c.desktop.states[id] = st
		}
		return &st, nil
	}
	if p.Client.Unit != "" && p.Client.Unit != e.Service {
		return fail("Изменилась служба выхода. Проверьте локальную привязку")
	}
	// Polling never holds the global VPN operation lock during discovery.
	app, t, discovery := c.desktop.discover(e.Service)
	if discovery == nil && p.Client.Unit != "" && p.Client != app {
		return fail("Изменилась установка клиента. Повторная привязка обязательна")
	}
	var menu string
	if discovery == nil {
		menu, _, discovery = t.Action()
		if discovery == nil {
			p.Client = app
		}
	}
	st.Running = menu == "disconnect"
	st.Wanted = st.Running || p.Auto && !p.Paused
	st.Phase = "idle"
	if st.Running {
		st.Phase = "connected"
	}
	if discovery != nil {
		if p.Client.Unit == "" || !p.Client.Valid() {
			return fail("Откройте клиент в рабочем столе. Для управления нужны одна служба и доступное меню VPN.")
		}
		st.Phase = "closed"
		if !vpn.DesktopReady() {
			st.Phase = "session"
		} else if p.Client.Running() {
			st.Phase = "menu"
		}
	}
	now := time.Now()
	if p.Attempts > 0 && !st.Running && !p.Paused && p.Auto {
		if p.Attempts >= recoveryLimit {
			st.Phase = "blocked"
			st.Wanted = false
		} else if p.Next > now.Unix() {
			st.Phase = "retry"
			st.RetryAt = p.Next
		}
	}
	if action == "poll" {
		if current, err := c.loadDesktop(id); err != nil || current != initial {
			return nil, errors.New("параметры запуска изменились")
		}
		c.desktop.publish(st)
		if st.Phase == "menu" && p.due(now.Unix()) && cfg.Health[id].AutoReconnect {
			c.desktop.mu.Lock()
			since := c.desktop.states[id].Since
			c.desktop.mu.Unlock()
			if now.Unix()-since >= 90 && verifyVPN(ctx, cfg, id) != nil && p.Client.Owned() {
				action = "restartApp"
			}
		}
		if st.Running {
			if p.Attempts == 0 || p.Paused {
				return &st, nil
			}
			if verifyVPN(ctx, cfg, id) != nil {
				c.desktop.mu.Lock()
				delete(c.desktop.stable, id)
				c.desktop.mu.Unlock()
				return &st, nil
			}
			c.desktop.mu.Lock()
			since := c.desktop.stable[id]
			if since.IsZero() {
				c.desktop.stable[id] = now
			}
			c.desktop.mu.Unlock()
			if since.IsZero() || now.Sub(since) < time.Minute {
				return &st, nil
			}
			action = "stable"
		} else if action != "restartApp" && (!p.due(now.Unix()) || st.Phase == "session" || st.Phase == "menu") {
			return &st, nil
		}
	}
	lock, err := vpnLock()
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	current, err := c.loadDesktop(id)
	if err != nil || current != initial || !c.desktopCurrent(id, rev) || ctx.Err() != nil {
		return nil, errors.New("состояние VPN изменилось, обновите панель")
	}
	// Revalidate the precise live command after taking the operation lock.
	if discovery == nil {
		check, _, err := t.Action()
		if err != nil || check != menu {
			return nil, errors.New("изменилось меню VPN")
		}
	}
	switch action {
	case "enable", "disable":
		p.Auto = action == "enable"
		st.Auto = p.Auto
	case "stable":
		p.Attempts, p.Next = 0, 0
	case "disconnect":
		if err := checkChildren(cfg, id, exits.Exit.WaitDisconnected); err != nil {
			return nil, err
		}
		p.Paused = true
		if err := c.saveDesktop(id, p); err != nil {
			return nil, err
		}
		st.Paused = true
		st.Wanted = false
		if st.Running {
			if err := t.DisconnectActive(); err != nil {
				return fail("Остановка не подтверждена. Автозапуск приостановлен")
			}
			st.Phase = "stopping"
		} else {
			st.Phase = "idle"
		}
	case "reconnect":
		if !st.Running {
			return nil, errors.New("клиент не подключён")
		}
		if err := checkChildren(cfg, id, exits.Exit.WaitDisconnected); err != nil {
			return nil, err
		}
		if err := cfg.Preflight(ctx, id); err != nil {
			return nil, err
		}
		st.Phase = "recovering"
		c.desktop.publish(st)
		err = restartVPN(t, e.WaitDisconnected, func() error { return verifyVPN(ctx, cfg, id) }, waitForVPN)
		if err != nil {
			return fail("Проверьте состояние клиента и маршрут после переподключения")
		}
		st.Phase = "connected"
		p.Paused = false
		p.Attempts, p.Next = 0, 0
	case "restartApp":
		if err := checkChildren(cfg, id, exits.Exit.WaitDisconnected); err != nil {
			return nil, err
		}
		if cfg.Preflight(ctx, id) != nil || verifyVPN(ctx, cfg, id) == nil {
			return &st, nil
		}
		if _, live, err := c.desktop.discover(e.Service); err == nil {
			if _, _, err := live.Action(); err == nil {
				return &st, nil
			}
		}
		p.Attempts++
		p.Next = now.Unix() + max(60, int64(cfg.Health[id].Cooldown))
		if err := c.saveDesktop(id, p); err != nil {
			return nil, err
		}
		if err := p.Client.RestartOwned(); err != nil {
			return fail(err.Error())
		}
		st.Phase = "preparing"
	case "poll", "connect":
		if st.Running {
			return nil, errors.New("VPN уже подключён")
		}
		if discovery != nil && (!vpn.DesktopReady() || p.Client.Running()) {
			return nil, errors.New("дождитесь рабочего стола и меню клиента")
		}
		if err := cfg.Preflight(ctx, id); err != nil {
			st.Phase = "waiting"
			return fail("Ожидаем доступный транспорт")
		}
		if err := e.WaitDisconnected(); err != nil {
			return fail("Проверьте действующий туннель перед подключением")
		}
		if action == "connect" {
			p.Paused = false
			p.Attempts = 0
		}
		p.Attempts++
		p.Next = now.Unix() + max(60, int64(cfg.Health[id].Cooldown))
		if err := c.saveDesktop(id, p); err != nil {
			return nil, err
		}
		st.Paused = false
		st.Wanted = true
		st.Phase = "preparing"
		c.desktop.publish(st)
		if discovery != nil {
			if err := p.Client.Start(); err != nil {
				return fail(err.Error())
			}
			// An application may connect itself while the tray is appearing.
			err = waitForVPN(20*time.Second, func() error {
				var live vpn.Desktop
				var err error
				live, t, err = c.desktop.discover(e.Service)
				if err != nil || live != p.Client {
					return errors.New("ожидание меню клиента")
				}
				menu, _, err = t.Action()
				return err
			})
			if err != nil {
				return fail("Приложение запущено, но меню пока недоступно")
			}
		}
		if menu == "connect" {
			if !c.desktopCurrent(id, rev) || cfg.Preflight(ctx, id) != nil || e.WaitDisconnected() != nil {
				return fail("Изменился маршрут или уже появился туннель")
			}
			if err := t.Set(true); err != nil {
				return fail("Команда подключения не подтверждена")
			}
		}
		st.Phase = "preparing"
	default:
		return nil, errors.New("неизвестная команда VPN")
	}
	if action != "disconnect" && action != "connect" && action != "poll" && action != "restartApp" {
		if err := c.saveDesktop(id, p); err != nil {
			return nil, err
		}
	}
	st.Wanted = st.Running && !st.Paused || p.Auto && !p.Paused || st.Phase == "preparing"
	c.desktop.publish(st)
	return &st, nil
}
