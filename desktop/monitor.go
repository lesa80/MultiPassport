package main

import (
	"context"
	"errors"
	"fyne.io/fyne/v2"
	"multipassport.local/v2/internal/checks"
	"multipassport.local/v2/internal/device"
	"net"
	"os"
	"path/filepath"
	"time"
)

func (p *proxy) report(ctx context.Context, u *upstream, start int64, state string) {
	r := device.Runtime{Scope: p.mode.scope, Build: "Windows " + previewName(), State: state, Remote: device.ExternalEndpoint(u.c.Endpoint), ProxyPort: p.addr.Port(), Started: start}
	if p.tun != nil {
		r.Interface = "MultiPassport"
		r.DNS = state == "connected"
		r.Domains = len(p.tun.names.Suffixes())
		if s := u.s.Settings; s != nil {
			r.IPv6 = s.IPv6
			r.UDP = s.UDP
		}
	}
	if s := u.s.Settings; s != nil {
		r.Resume = s.Resume
		r.Recover = s.Recover
	}
	if state != "connected" {
		_, _ = u.c.Report(ctx, r)
		return
	}
	req, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	_ = checks.Sync(req, u.c, u.s, p.dir, r)
}
func resumeMarker(root string) string {
	return filepath.Join(device.SelectedDir(root), "windows-resume")
}
func markResume(root string, on bool) {
	file := resumeMarker(root)
	if !on {
		_ = os.Remove(file)
		return
	}
	_ = os.WriteFile(file, []byte("resume"), 0600)
}
func (u *ui) restore() {
	if b, e := os.ReadFile(resumeMarker(u.root)); e == nil && string(b) == "resume" && len(device.SavedServers(u.root)) > 0 {
		u.toggle()
	}
}
func (u *ui) watch(gen int, dir string, p *proxy, up *upstream) {
	start := time.Now().UnixMilli()
	var done <-chan struct{}
	if p.tun != nil {
		done = p.tun.done
	}
	stop := func(msg string) {
		p.current.Store(nil)
		fyne.Do(func() {
			if gen == u.gen {
				markResume(u.root, false)
				u.shutdown()
				u.page = ""
				u.notice = msg
				u.render()
			}
		})
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		p.report(ctx, up, start, "off")
	}()
	update := func(next *upstream) {
		p.current.Store(next)
		fyne.Do(func() {
			if gen != u.gen {
				return
			}
			if u.panelCancel != nil {
				u.panelCancel()
				u.panelCancel = nil
			}
			u.active = next
			u.notice = ""
			if next == nil {
				u.page = ""
				u.notice = "Ожидание сети. Можно остановить подключение."
			} else {
				markResume(u.root, next.s.Settings != nil && next.s.Settings.Resume)
			}
			u.render()
		})
	}
	last, probe := time.Time{}, time.Now()
	retry := false
	for {
		if !retry && time.Since(last) >= 30*time.Second {
			last = time.Now()
			go p.report(p.ctx, up, start, "connected")
		}
		delay := 8 * time.Second
		if retry {
			delay = 3 * time.Second
		}
		select {
		case <-p.ctx.Done():
			return
		case <-done:
			stop("Туннель закрылся. Подключитесь снова.")
			return
		case <-time.After(delay):
		}
		ctx, cancel := context.WithTimeout(p.ctx, 14*time.Second)
		var next *upstream
		var err error
		if retry {
			lookup := net.DefaultResolver.LookupNetIP
			if p.tun != nil {
				lookup = serverLookup
			}
			next, err = connect(ctx, dir, u.store, lookup, p.tun != nil)
		} else {
			var s device.Session
			s, err = up.c.Session(ctx)
			next = &upstream{up.c, s}
			if err == nil && p.tun != nil && device.ExternalEndpoint(up.c.Endpoint) && time.Since(probe) >= 30*time.Second {
				if local, e := up.c.LocalSession(ctx, dir, "", serverLookup); e == nil && local.Revision == up.s.Revision {
					if preferred, e := connect(ctx, dir, u.store, serverLookup, true); e == nil {
						next = preferred
					}
				}
			}
		}
		cancel()
		if p.ctx.Err() != nil {
			return
		}
		if err == nil {
			m, e := plan(next.s)
			if e != nil || m != p.mode || next.s.Revision != up.s.Revision {
				stop("Параметры устройства изменились. Подключитесь снова.")
				return
			}
			changed := retry || next.c.Endpoint != up.c.Endpoint || next.s.RulesRevision != up.s.RulesRevision || next.s.ExternalPanel != up.s.ExternalPanel || settingsChanged(up.s, next.s)
			if changed && p.tun != nil {
				p.tun.replace(next)
			}
			if p.tun != nil && (changed || time.Since(probe) >= 30*time.Second) {
				err = p.tun.probe()
				probe = time.Now()
			}
			if err == nil {
				if changed {
					up = next
					update(next)
					last = time.Time{}
				}
				retry = false
				continue
			}
		}
		if p.ctx.Err() != nil {
			return
		}
		if up.s.Settings != nil && !up.s.Settings.Recover {
			stop("Связь потеряна. Автовосстановление отключено на сервере.")
			return
		}
		if !retry {
			update(nil)
		}
		retry = true
	}
}
func settingsChanged(a, b device.Session) bool {
	if a.Settings == nil || b.Settings == nil {
		return a.Settings != b.Settings
	}
	return *a.Settings != *b.Settings
}

func (u *ui) start(ctx context.Context, gen int, dir string, port int) (*proxy, *upstream, error) {
	up, e := connect(ctx, dir, u.store, net.DefaultResolver.LookupNetIP, false)
	if e != nil {
		return nil, nil, e
	}
	m, e := plan(up.s)
	if e != nil {
		return nil, nil, e
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	p := &proxy{ctx: ctx, dir: dir}
	budget := new(flowBudget)
	var tun *tunnel
	if m.scope != "proxy" {
		fyne.Do(func() {
			if gen == u.gen {
				u.notice = "Подтвердите создание TUN в окне Windows. Затем проверим DNS и связь с сервером."
				u.render()
			}
		})
		tun, e = budget.openTunnel(ctx, dir, up, m)
		if e != nil {
			return nil, nil, e
		}
	}
	if m.proxy {
		p, e = budget.listenPreferred(ctx, dir, up, u.who, port)
		if e != nil {
			return nil, nil, errors.New("Не удалось открыть порт локального прокси")
		}
	}
	p.tun = tun
	p.mode = m
	p.current.Store(up)
	return p, up, ctx.Err()
}
