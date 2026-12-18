package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"multipassport.local/v2/internal/control"
	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/vpn"
)

func reconnect(args []string) error {
	apply := len(args) == 2 && args[0] == "--apply"
	if !apply && len(args) != 1 {
		return errors.New(usage)
	}
	target := args[len(args)-1]
	dir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(dir, "multipassport2", "exits.json"))
	if err != nil {
		return err
	}
	defer f.Close()
	c, err := exits.Load(f)
	if err != nil {
		return err
	}
	chain, err := c.Chain(target)
	if err != nil {
		return err
	}
	if len(chain) < 2 {
		return fmt.Errorf("%s: нет зависимостей VPN", target)
	}
	vpns := chain[1:]
	for id, e := range c.Exits {
		if slices.Contains(vpns, e.Transport) && !slices.Contains(vpns, id) {
			return fmt.Errorf("%s также зависит от %s, нельзя перезапустить только эту цепочку", id, e.Transport)
		}
	}
	lock, err := os.OpenFile(control.Socket()+".reconnect", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("переподключение уже выполняется")
	}
	menus := map[string]vpn.Tray{}
	initial := map[string]bool{}
	for _, id := range vpns {
		t, err := vpn.Find(c.Exits[id].TrayExecutable)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		action, _, err := t.Action()
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		menus[id], initial[id] = t, action == "disconnect"
	}
	client := http.Client{Timeout: 35 * time.Second, Transport: &http.Transport{DialContext: socket, DisableKeepAlives: true}}
	response, err := client.Get("http://local/v1/exits")
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode != 200 || response.Header.Get("X-MP-Revision") != c.Revision() {
		return errors.New("профиль на диске не совпадает с работающим сервером или сервер недоступен")
	}
	if err := preflight(c, vpns[0]); err != nil {
		return err
	}
	reverse := slices.Clone(vpns)
	slices.Reverse(reverse)
	fmt.Println("Отключение:", strings.Join(reverse, " → "))
	fmt.Println("Подключение:", strings.Join(chain, " → "))
	if !apply {
		fmt.Println("Предпросмотр. Для переподключения добавьте --apply перед именем выхода.")
		return nil
	}
	err = cycle(c, menus, vpns, reverse)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Сбой. Восстанавливаю исходные подключения с проверкой транспорта.")
		for _, id := range reverse {
			if !initial[id] {
				if e := menus[id].Set(false); e != nil {
					err = errors.Join(err, e)
				}
			}
		}
		restoreErr := restoreChain(vpns, initial, func(id string) error {
			return bringUp(c, id, menus[id], func() error {
				ctx, cancel := context.WithTimeout(context.Background(), c.Timeout())
				defer cancel()
				return c.VerifyTransport(ctx, id)
			})
		}, func(id string) error { return checkSite(c, id) })
		return errors.Join(err, restoreErr)
	}
	return err
}

// A site outage must not strand a previously enabled dependent VPN. Restore
// verified transports first, then report application-level failures.
func restoreChain(order []string, initial map[string]bool, enable, check func(string) error) error {
	for _, id := range order {
		if initial[id] {
			if err := enable(id); err != nil {
				return fmt.Errorf("восстановление транспорта %s: %w", id, err)
			}
			fmt.Println(id, "· транспорт восстановлен")
		}
	}
	var failures error
	for _, id := range order {
		if initial[id] {
			if err := check(id); err != nil {
				failures = errors.Join(failures, fmt.Errorf("проверка сайта через %s: %w", id, err))
			}
		}
	}
	return failures
}

func preflight(c exits.Config, id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout())
	defer cancel()
	return c.Preflight(ctx, id)
}

func cycle(c exits.Config, menus map[string]vpn.Tray, vpns, reverse []string) error {
	for _, id := range reverse {
		t := menus[id]
		if err := t.Set(false); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		if err := waitUntil(25*time.Second, func() error {
			action, _, err := t.Action()
			if err != nil {
				return err
			}
			if action != "connect" {
				return fmt.Errorf("%s ещё подключён", id)
			}
			return c.Exits[id].WaitDisconnected()
		}); err != nil {
			return err
		}
		fmt.Println(id, "отключён")
	}
	for _, id := range vpns {
		if err := bringUp(c, id, menus[id], func() error { return checkSite(c, id) }); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	return nil
}

func checkSite(c exits.Config, id string) error {
	msg, err := probe(id, c.Exits[id].Probe)
	if msg != "" {
		fmt.Println(msg)
	}
	return err
}

func bringUp(c exits.Config, id string, t vpn.Tray, verify func() error) error {
	if err := waitUntil(15*time.Second, func() error { return preflight(c, id) }); err != nil {
		return err
	}
	if err := t.Set(true); err != nil {
		return err
	}
	return waitUntil(45*time.Second, func() error {
		action, _, err := t.Action()
		if err != nil {
			return err
		}
		if action != "disconnect" {
			return fmt.Errorf("%s ещё не подключён", id)
		}
		return verify()
	})
}

func waitUntil(d time.Duration, check func() error) error {
	end := time.Now().Add(d)
	for {
		err := check()
		if err == nil || time.Now().After(end) {
			return err
		}
		time.Sleep(time.Second)
	}
}
