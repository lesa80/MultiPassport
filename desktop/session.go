package main

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/panel"
)

// Fields belong to the Fyne event loop. Workers publish results only for
// the same generation, including after Stop, a server switch, or exit.
type ui struct {
	a           fyne.App
	w           fyne.Window
	tray        desktop.App
	root        string
	store       device.KeyStore
	port        int
	who         func(netip.AddrPort, netip.AddrPort) string
	page        string
	gen         int
	cancel      context.CancelFunc
	panelCancel context.CancelFunc
	p           *proxy
	active      *upstream
	busy        bool
	notice      string
}

func (u *ui) shutdown() {
	u.gen++
	if u.panelCancel != nil {
		u.panelCancel()
		u.panelCancel = nil
	}
	if u.cancel != nil {
		u.cancel()
		u.cancel = nil
	}
	u.p = nil
	u.active = nil
}
func (u *ui) toggle() {
	if u.busy {
		return
	}
	if u.cancel != nil {
		u.shutdown()
		u.notice = ""
		u.page = ""
		u.render()
		return
	}
	if len(device.SavedServers(u.root)) == 0 {
		u.page = "add"
		u.render()
		return
	}
	u.page = ""
	u.notice = ""
	u.gen++
	gen := u.gen
	ctx, cancel := context.WithCancel(context.Background())
	u.cancel = cancel
	u.render()
	dir := device.SelectedDir(u.root)
	port := u.port
	go func() {
		up, err := connect(ctx, dir, u.store)
		var p *proxy
		if err == nil && ctx.Err() == nil {
			p, err = listen(ctx, dir, up, u.who, port)
		}
		if ctx.Err() != nil {
			return
		}
		fyne.Do(func() {
			if gen != u.gen {
				return
			}
			if err != nil {
				u.shutdown()
				u.notice = err.Error()
				u.render()
				return
			}
			u.active = up
			u.p = p
			u.port = int(p.addr.Port())
			u.render()
			go u.watch(gen, dir, p, up)
		})
	}()
}

func (u *ui) watch(gen int, dir string, p *proxy, up *upstream) {
	start := time.Now().Unix()
	last := time.Time{}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		if time.Since(last) >= 25*time.Second {
			p.report(p.ctx, up, start, "connected")
			last = time.Now()
		}
		select {
		case <-p.ctx.Done():
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			p.report(ctx, up, start, "off")
			cancel()
			return
		case <-tick.C:
		}
		ctx, cancel := context.WithTimeout(p.ctx, 9*time.Second)
		s, err := up.c.Session(ctx)
		cancel()
		if p.ctx.Err() != nil {
			return
		}
		if err == nil && s.Settings != nil && !s.Settings.Proxy {
			err = errors.New("локальный прокси отключён сервером")
		}
		if err != nil {
			p.current.Store(nil)
			fyne.Do(func() {
				if gen == u.gen {
					u.shutdown()
					u.page = ""
					u.notice = "Связь потеряна. Проверьте сеть и подключитесь снова."
					u.render()
				}
			})
			return
		}
		if s.RulesRevision != up.s.RulesRevision || s.Revision != up.s.Revision || s.ExternalPanel != up.s.ExternalPanel {
			next := &upstream{up.c, s}
			p.current.Store(next)
			up = next
			fyne.Do(func() {
				if gen == u.gen {
					if u.panelCancel != nil {
						u.panelCancel()
						u.panelCancel = nil
					}
					u.active = next
					if u.page != "add" {
						u.render()
					}
				}
			})
		}
	}
}

func (u *ui) pair(code string) {
	if u.busy || u.cancel != nil {
		return
	}
	addresses, err := device.InvitationAddresses(code)
	if err != nil {
		dialog.ShowError(err, u.w)
		return
	}
	d := dialog.NewConfirm("Добавить сервер?", "Адреса из приглашения\n"+addresses, func(ok bool) {
		if !ok || u.busy || u.cancel != nil {
			return
		}
		u.busy = true
		u.render()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			err := device.AddServer(ctx, u.root, code, u.store)
			fyne.Do(func() {
				u.busy = false
				if err != nil {
					u.render()
					dialog.ShowError(err, u.w)
					return
				}
				u.page = ""
				u.toggle()
			})
		}()
	}, u.w)
	d.SetConfirmText("Добавить")
	d.SetDismissText("Отмена")
	d.Show()
}

func (u *ui) openPanel() {
	if u.active == nil {
		return
	}
	c := u.active.c
	if device.ExternalEndpoint(c.Endpoint) && !u.active.s.ExternalPanel {
		dialog.ShowInformation("Веб-панель", "Доступ к панели извне выключен на сервере.", u.w)
		return
	}
	if u.panelCancel != nil {
		u.panelCancel()
	}
	ctx, cancel := context.WithCancel(u.p.ctx)
	u.panelCancel = cancel
	go func() {
		err := panel.Serve(ctx, c, func(raw string) {
			uri, e := url.Parse(raw)
			if e != nil {
				return
			}
			fyne.Do(func() {
				if ctx.Err() == nil {
					if e := u.a.OpenURL(uri); e != nil {
						dialog.ShowInformation("Веб-панель", "Не удалось открыть браузер.", u.w)
					}
				}
			})
		})
		if err != nil && ctx.Err() == nil {
			fyne.Do(func() { dialog.ShowError(err, u.w) })
		}
	}()
}
