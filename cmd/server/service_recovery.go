package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/vpn"
)

// The root-owned grant is local. Neither the web API nor a restored profile
// can authorise a new service. The privileged side rechecks it on every call.
func recoverySocket() string {
	return fmt.Sprintf("/run/multipassport-recovery-%d.sock", os.Getuid())
}

type serviceRequest struct {
	ID   string `json:"id"`
	Unit string `json:"unit"`
}

func serviceGranted(id, unit string) bool {
	path := fmt.Sprintf("/etc/multipassport/recovery-%d/%x.json", os.Getuid(), sha256.Sum256([]byte(unit)))
	var grant serviceRequest
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &grant) != nil || grant != (serviceRequest{id, unit}) {
		return false
	}
	st, err := os.Stat(recoverySocket())
	return err == nil && st.Mode()&os.ModeSocket != 0
}

func serviceCommand(ctx context.Context, id, unit string, checkOnly bool) error {
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "unix", recoverySocket())
	if err != nil {
		return errors.New("помощник восстановления недоступен")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(45 * time.Second))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	action, expected := "restart", "restarted\n"
	if checkOnly {
		action, expected = "check", "ready\n"
	}
	if json.NewEncoder(conn).Encode(map[string]string{"id": id, "unit": unit, "action": action}) == nil {
		result, err := bufio.NewReaderSize(conn, 64).ReadSlice('\n')
		if err == nil {
			switch string(result) {
			case expected:
				return nil
			case "cooldown\n":
				return errors.New("действует защитная пауза службы")
			}
		}
	}
	return errors.New("нет подтверждения от службы восстановления. Проверьте разрешение и журнал службы восстановления")
}

func serviceEligible(cfg exits.Config, id string, p desktopPolicy, b managedBinding) bool {
	e := cfg.Exits[id]
	h := cfg.Health[id]
	pair, err := cfg.Pair()
	return err == nil && pair.ID != id && h.AutoReconnect && h.ConfirmURL != "" && p.Auto && !p.Paused && !p.SkipService &&
		p.Client.Unit == e.Service && desktopEligible(cfg, id, b) && cfg.Exits[e.Transport].Type == "physical"
}

func (c *console) recoveryPermission(cfg exits.Config, id string) (desktopPolicy, bool) {
	p, err := c.loadDesktop(id)
	if err != nil || !serviceEligible(cfg, id, p, managedRegistration(cfg)) || !serviceGranted(id, p.Client.Unit) {
		return p, false
	}
	return p, true
}

// Caller holds vpnLock across the final checks and the recovery. An unrelated
// application or a menu that is already disconnected must never be started.
func (c *console) recoverService(ctx context.Context, cfg exits.Config, id string, grant desktopPolicy) error {
	rev := cfg.Revision()
	app := grant.Client
	current := func() bool {
		p, ok := c.recoveryPermission(cfg, id)
		return ok && p == grant && c.desktopCurrent(id, rev)
	}
	if !current() || !vpn.DesktopReady() || cfg.Preflight(ctx, id) != nil || checkChildren(cfg, id, exits.Exit.WaitDisconnected) != nil {
		return errors.New("изменились условия восстановления")
	}
	live, t, err := c.desktop.discover(app.Unit)
	if err != nil || live != app {
		return errors.New("не подтверждена привязка приложения")
	}
	action, _, err := t.Action()
	if err != nil || action != "disconnect" || !current() {
		return errors.New("VPN остановлен или меню изменилось")
	}
	owned := app.Owned()
	if err = serviceCommand(ctx, id, app.Unit, false); err != nil {
		return err
	}
	// A new daemon may invalidate the old menu. Only relaunch our own
	// application. A user-started instance is never killed.
	if !current() {
		return errors.New("профиль изменился после перезапуска")
	}
	if owned && app.Owned() {
		if err = app.RestartOwned(); err != nil {
			return err
		}
	}
	sent := false
	return waitForVPN(55*time.Second, func() error {
		if ctx.Err() != nil || !current() {
			return errors.New("восстановление приостановлено")
		}
		live, menu, err := c.desktop.discover(app.Unit)
		if err != nil || live != app {
			return errors.New("ожидание меню клиента")
		}
		a, _, err := menu.Action()
		if err != nil {
			return err
		}
		if a == "disconnect" {
			return verifyVPN(ctx, cfg, id)
		}
		if a == "connect" && !sent && cfg.Exits[id].WaitDisconnected() == nil && cfg.Preflight(ctx, id) == nil && current() {
			sent = true
			if err = menu.Set(true); err != nil {
				return err
			}
		}
		return errors.New("ожидание подключения после перезапуска службы")
	})
}
