package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"os"
	"os/exec"
	"time"

	"multipassport.local/v2/internal/exits"
)

func checkPair(cfg exits.Config, managed string) error {
	p, err := cfg.Pair()
	if err != nil {
		return err
	}
	if p.ID != "" && p.ID != managed && !networkPeer(cfg, p.ID) {
		return fmt.Errorf("помощник маршрутов не управляет выходом %s", p.ID)
	}
	return nil
}

// The health worker owns all transitions, including manual return requests.
func (c *console) requestReturn(cfg exits.Config, id string, apply bool) (string, error) {
	p, err := cfg.Pair()
	if err != nil || id == "" || p.ID != id || p.Selected(cfg) != p.Reserve || (c.peerID != id || c.route == nil) && !networkPeer(cfg, id) {
		return "", errors.New("резервная цепочка не активна")
	}
	m := &c.health
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.states[id]
	if !ok || s.busy || s.manual || s.revision != cfg.Revision() {
		return "", errors.New("дождитесь окончания проверки VPN")
	}
	if !apply {
		return "Вернуть «" + cfg.Routing.Names[p.Primary] + "» для всех устройств? Текущие соединения могут прерваться. Если проверка не пройдёт, сервер вернёт резервный маршрут.", nil
	}
	s.manual = true
	s.next = time.Time{}
	m.states[id] = s
	return "Запрошен возврат на основной путь. Результат появится в журнале восстановления VPN.", nil
}

func (c *console) manualReturn(ctx context.Context, cfg exits.Config, id string, s *healthStatus) {
	s.manual = false
	lock, err := vpnLock()
	if err == nil {
		defer lock.Close()
		p, _ := cfg.Pair()
		if p.ID != id || p.Selected(cfg) != p.Reserve || cfg.Revision() != c.config().Revision() {
			err = errors.New("изменились настройки VPN")
		} else {
			var tray vpnMenu
			tray, err = vpnTray(cfg, id)
			if err == nil {
				c.tryTransport(ctx, cfg, p, s, tray)
				return
			}
		}
	}
	s.record(time.Now(), cfg.Health[id], "blocked", err.Error())
}

// Keep renewing the candidate lease while checks run. Other goroutines still
// see the last committed configuration until the new path has been verified.
func (c *console) switchLease(cfg exits.Config, trial bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trial = nil
	if pair, _ := cfg.Pair(); networkPeer(cfg, pair.ID) {
		if _, err := c.networkSync(context.Background(), cfg, false, ""); err != nil {
			return err
		}
	} else if res := c.route.Sync(cfg, false); res.Error != "" {
		return errors.New(res.Error)
	}
	if trial {
		c.trial = &cfg
	}
	return nil
}

func (c *console) saveTransport(before, after exits.Config) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	orig, err := os.ReadFile(c.path)
	if err != nil {
		return err
	}
	cur, err := exits.Load(bytes.NewReader(orig))
	if err != nil || cur.Revision() != before.Revision() || c.cfg.Revision() != before.Revision() {
		return errors.New("профиль изменился во время проверки")
	}
	data, err := json.MarshalIndent(after, "", "  ")
	if err != nil {
		return err
	}
	if err = writeAtomic(c.path+".bak", orig); err != nil {
		return err
	}
	if err = writeAtomic(c.path, append(data, '\n')); err != nil {
		return err
	}
	c.cfg = after
	c.trial = nil
	return nil
}

// Called with the VPN operation lock held. Even a failed Sync may have
// reached the helper, so renew the original lease on every failure.
func (c *console) transition(before, after exits.Config, test func() error) error {
	err := c.switchLease(after, true)
	if err == nil {
		err = test()
	}
	if err == nil {
		err = c.saveTransport(before, after)
	}
	if err == nil {
		return nil
	}
	if rollback := c.switchLease(before, false); rollback != nil {
		return errors.Join(err, fmt.Errorf("не удалось вернуть маршрут: %w", rollback))
	}
	return fmt.Errorf("%w. Прежний маршрут восстановлен", err)
}

func checkVPN(ctx context.Context, cfg exits.Config, id string) (string, string) {
	return measure(cfg.Health[id], cfg.Exits[id].Probe, func(url string) (string, error) { return healthRequest(ctx, cfg, id, url) })
}

func verifyVPN(ctx context.Context, cfg exits.Config, id string) error {
	check, cancel := context.WithTimeout(ctx, cfg.Timeout())
	defer cancel()
	return cfg.VerifyTransport(check, id)
}

func (c *console) prepareTransport(ctx context.Context, after exits.Config, id string, t vpnMenu) error {
	if (c.peerID != id || c.route == nil) && !networkPeer(after, id) {
		return errors.New("нет помощника маршрутов")
	}
	parent := after.Exits[id].Transport
	if after.Exits[parent].Type == "vpn" {
		if err := verifyVPN(ctx, after, parent); err != nil {
			return err
		}
		if state, msg := checkVPN(ctx, after, parent); state == "failed" {
			return fmt.Errorf("нет связи через %s · %s", parent, msg)
		}
	}
	if networkPeer(after, id) {
		if _, err := c.networkSync(ctx, after, true, ""); err != nil {
			return err
		}
	} else if res := c.route.Sync(after, true); res.Error != "" {
		return errors.New(res.Error)
	}
	if err := checkChildren(after, id, exits.Exit.WaitDisconnected); err != nil {
		return err
	}
	a, _, err := t.Action()
	if err != nil {
		return err
	}
	if a != "disconnect" {
		return errors.New("VPN отключён вручную")
	}
	return ctx.Err()
}

func (c *console) tryTransport(ctx context.Context, cfg exits.Config, p exits.Pair, s *healthStatus, t vpnMenu) {
	after := p.Alternate(cfg)
	id := p.ID
	policy := cfg.Health[id]
	names := cfg.Routing.Names
	title := names[p.Selected(cfg)] + " → " + names[p.Selected(after)]
	if err := c.prepareTransport(ctx, after, id, t); err != nil {
		s.record(time.Now(), policy, "blocked", title+" · "+err.Error())
		return
	}
	s.Attempts++
	s.State = "switching"
	s.Message = title
	c.health.publish(id, *s, false)
	var state, msg string
	err := c.transition(cfg, after, func() error {
		verify := func() error { return verifyVPN(ctx, after, id) }
		// A UDP peer can roam without tearing down its tunnel.
		if err := verify(); err == nil {
			state, msg = checkVPN(ctx, after, id)
			if state == "partial" {
				return errors.New(msg)
			}
			if state == "ok" {
				return verify()
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := restartVPN(t, after.Exits[id].WaitDisconnected, verify, waitForVPN); err != nil {
			return err
		}
		state, msg = checkVPN(ctx, after, id)
		if state != "ok" {
			return errors.New(msg)
		}
		return verify()
	})
	if cfg.Routing.Notify {
		summary := "Транспорт VPN изменён"
		if err != nil {
			summary = "Не удалось изменить транспорт VPN"
		}
		notify, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if notifyErr := exec.CommandContext(notify, "busctl", "--user", "--timeout=2s", "--", "call",
			"org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
			"Notify", "susssasa{sv}i", "MultiPassport", "0", "network-vpn", summary, html.EscapeString(title), "0", "0", "7000").Run(); notifyErr != nil {
			log.Printf("Уведомление VPN: %v", notifyErr)
		}
	}
	s.RetryAt = time.Now().Add(time.Duration(policy.Cooldown) * time.Second).UnixMilli()
	if err != nil {
		s.record(time.Now(), policy, "recoveryError", title+" · "+err.Error())
		return
	}
	s.revision = after.Revision()
	s.record(time.Now(), policy, state, title+" · "+msg)
}
