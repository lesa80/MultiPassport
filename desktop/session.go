package main

import (
	"context"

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
	pathCancel     context.CancelFunc
	trafficCancel  context.CancelFunc
	pathGeneration int
	cameraCancel   context.CancelFunc
	cameraBox      dialog.Dialog
	checking       bool
	a              fyne.App
	w              fyne.Window
	tray           desktop.App
	root           string
	store          device.KeyStore
	port           int
	who            func(netip.AddrPort, netip.AddrPort) string
	page           string
	gen            int
	cancel         context.CancelFunc
	panelCancel    context.CancelFunc
	p              *proxy
	active         *upstream
	busy           bool
	notice         string
}

func (u *ui) shutdown() {
	if u.trafficCancel != nil {
		u.trafficCancel()
		u.trafficCancel = nil
	}
	u.stopCamera()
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
	if u.busy || u.cameraCancel != nil {
		return
	}
	if u.cancel != nil {
		markResume(u.root, false)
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
	if port == 0 {
		port = loadPort(u.root)
	}
	go func() {
		p, up, err := u.start(ctx, gen, dir, port)
		if ctx.Err() != nil {
			return
		}
		fyne.Do(func() {
			if gen != u.gen {
				return
			}
			if err != nil {
				markResume(u.root, false)
				u.shutdown()
				u.notice = err.Error()
				u.render()
				return
			}
			u.notice = ""
			markResume(u.root, up.s.Settings != nil && up.s.Settings.Resume)
			u.active = up
			u.p = p
			if p.addr.IsValid() {
				u.port = int(p.addr.Port())
				if port != 0 && u.port != port {
					u.notice = "Прежний порт недоступен. Скопируйте новый адрес прокси в настройки приложений."
				}
				if e := rememberPort(u.root, u.port); e != nil {
					u.notice += " Не удалось сохранить порт для следующего запуска."
				}
			}
			u.render()
			go u.watch(gen, dir, p, up)
		})
	}()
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
