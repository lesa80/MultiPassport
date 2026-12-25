package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"multipassport.local/v2/internal/exits"
)

// Registration is machine-local. A web edit can never supply a command,
// destination or credentials. Only a matching service and stable ID qualify.
type managedBinding struct {
	ID      string `json:"id"`
	Unit    string `json:"unit"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

type managedStatus struct {
	ServiceAllowed  bool   `json:"serviceAllowed,omitempty"`
	ServiceRecovery bool   `json:"serviceRecovery,omitempty"`
	Desktop         bool   `json:"desktop,omitempty"`
	Paused          bool   `json:"paused,omitempty"`
	Issue           string `json:"issue,omitempty"`
	ID              string `json:"id"`
	Unit            string `json:"unit"`
	Phase           string `json:"phase"`
	Since           int64  `json:"since"`
	RetryAt         int64  `json:"retryAt"`
	Auto            bool   `json:"auto"`
	Running         bool   `json:"running"`
	Wanted          bool   `json:"wanted"`
}

func (b managedBinding) matchesOutlet(cfg exits.Config) bool {
	e := cfg.Exits[b.ID]
	if b.ID == "" || b.Unit == "" || e.Type != "vpn" || e.Service != b.Unit || e.AutoLink != "unit:"+b.Unit || cfg.Exits[e.Transport].Type != "physical" || cfg.Health[b.ID].AutoReconnect {
		return false
	}
	return true
}

// Keep a disabled gateway visible to administrators, without granting control.
func (b managedBinding) routeDisabled(cfg exits.Config) bool {
	if !b.matchesOutlet(cfg) || b.matches(cfg) {
		return false
	}
	for _, r := range cfg.SystemRoutes {
		if r.Disabled && r.Exit == b.ID && r.Kind == "gateway" && r.Auto {
			return true
		}
	}
	return false
}

func (b managedBinding) matches(cfg exits.Config) bool {
	if !b.matchesOutlet(cfg) {
		return false
	}
	for _, r := range cfg.ActiveRoutes() {
		if r.Exit == b.ID && r.Kind == "gateway" && r.Auto {
			return true
		}
	}
	return false
}

func localManagedProfile() (b managedBinding) {
	data, err := os.ReadFile(fmt.Sprintf("/etc/multipassport/managed-%d/profile.json", os.Getuid()))
	if err != nil || json.Unmarshal(data, &b) != nil {
		return managedBinding{}
	}
	return b
}

func managedRegistration(cfg exits.Config) managedBinding {
	b := localManagedProfile()
	if !b.matches(cfg) {
		return managedBinding{}
	}
	return b
}

func (b managedBinding) send(ctx context.Context, action string) *managedStatus {
	if b.ID == "" {
		return nil
	}
	failure := &managedStatus{ID: b.ID, Unit: b.Unit, Phase: "offline"}
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	conn, err := d.DialContext(ctx, "unix", fmt.Sprintf("/run/multipassport-managed-%d/control", os.Getuid()))
	if err != nil {
		return failure
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(800 * time.Millisecond))
	var st managedStatus
	if json.NewEncoder(conn).Encode(map[string]string{"id": b.ID, "action": action}) != nil ||
		json.NewDecoder(io.LimitReader(conn, 2048)).Decode(&st) != nil || st.ID != b.ID || st.Unit != b.Unit || st.Phase == "" {
		return failure
	}
	return &st
}

func (c *console) managedCommand(ctx context.Context, id, action, rev string) (*managedStatus, error) {
	cfg := c.config()
	if desktopEligible(cfg, id, managedRegistration(cfg)) {
		switch action {
		case "checkService":
			p, ok := c.recoveryPermission(cfg, id)
			if !ok || !c.desktopCurrent(id, rev) || !p.Client.Valid() {
				return nil, errors.New("проверьте разрешение и настройки восстановления")
			}
			if err := serviceCommand(ctx, id, p.Client.Unit, true); err != nil {
				return nil, err
			}
			st := c.desktopSnapshot(cfg)[id]
			return &st, nil
		case "enable", "disable", "connect", "disconnect", "reconnect", "allowService", "skipService":
			return c.desktopStep(ctx, id, action, rev)
		default:
			return nil, errors.New("Неизвестная команда VPN")
		}
	}
	switch action {
	case "connect", "disconnect", "enable", "disable", "reconnect":
	default:
		return nil, errors.New("Неизвестная команда VPN")
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	b := managedRegistration(c.cfg)
	if b.ID == "" || id != b.ID || c.cfg.Revision() != rev || c.network.pending != nil || c.trial != nil {
		return nil, errors.New("Профиль изменён или идёт проверка маршрутов. Обновите панель")
	}
	if action == "disconnect" || action == "reconnect" {
		for other, child := range c.cfg.Exits {
			if child.Transport == id && child.WaitDisconnected() != nil {
				return nil, fmt.Errorf("Сначала отключите %s", other)
			}
		}
	}
	st := b.send(ctx, action)
	if st.Phase == "offline" {
		return nil, errors.New("Действие не подтверждено. Проверьте состояние службы и паузу между входами")
	}
	select {
	case c.network.changes <- time.Now():
	default:
	}
	return st, nil
}
