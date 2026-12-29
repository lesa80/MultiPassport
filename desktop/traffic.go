package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"multipassport.local/v2/internal/device"
)

type byteCounters struct{ down, up atomic.Int64 }

// The local HTTP exchange and the remote control protocol are outside the relay.
type meteredRemote struct {
	net.Conn
	meter *byteCounters
}

func (c *meteredRemote) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.meter.down.Add(int64(n))
	return n, err
}
func (c *meteredRemote) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.meter.up.Add(int64(n))
	return n, err
}
func (c *meteredRemote) CloseWrite() error {
	if x, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return x.CloseWrite()
	}
	return nil
}

func (p *proxy) totals() (total, direct device.OutletBytes) {
	total.Down, total.Up = p.traffic.down.Load(), p.traffic.up.Load()
	direct.Down, direct.Up = int64(p.direct.Down.Load()), int64(p.direct.Up.Load())
	if t := p.tun; t != nil {
		// CONNECT uses loopback, outside the TUN. Direct is a subset of both.
		total.Down += t.traffic.down.Load()
		total.Up += t.traffic.up.Load()
		direct.Down += int64(t.direct.Down.Load())
		direct.Up += int64(t.direct.Up.Load())
	}
	return
}

func volume(value float64) string {
	units := [...]string{"Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ", "ЭБ"}
	i := 0
	for value >= 999.5 && i < len(units)-1 {
		value /= 1000
		i++
	}
	digits := 0
	if i > 0 && value < 99.95 {
		digits = 1
	}
	if i >= 3 && value < 10 {
		digits = 2
	}
	return strings.Replace(fmt.Sprintf("%.*f %s", digits, value, units[i]), ".", ",", 1)
}

func rate(now, prev int64, elapsed time.Duration) string {
	if now < prev || elapsed <= 0 || elapsed > 3*time.Second {
		return "—"
	}
	return volume(float64(now-prev)/elapsed.Seconds()) + "/с"
}

type reading struct {
	label     *widget.Label
	last      device.OutletBytes
	ready     bool
	refreshed time.Time
}

func (r *reading) update(v device.OutletBytes, dt time.Duration) {
	if !r.ready {
		dt = 0
	}
	r.label.SetText("↓ " + rate(v.Down, r.last.Down, dt) + " · " + volume(float64(v.Down)) +
		"\n↑ " + rate(v.Up, r.last.Up, dt) + " · " + volume(float64(v.Up)))
	r.last = v
	r.ready = true
	r.refreshed = time.Now()
}

func (u *ui) trafficView(details bool, open func()) fyne.CanvasObject {
	p := u.p
	total := reading{label: note("")}
	direct := reading{label: note("")}
	initial, baseline := p.totals()
	total.update(initial, 0)
	direct.update(device.OutletBytes{}, 0)
	var body fyne.CanvasObject = container.NewBorder(nil, nil, nil, btn("Трафик", theme.NavigateNextIcon(), open), total.label)
	ctx, cancel := context.WithCancel(p.ctx)
	u.trafficCancel = cancel
	outlets := map[string]*reading{}
	if details {
		heading := "Туннель за сеанс"
		if p.tun == nil {
			heading = "Локальный прокси за сеанс"
		} else if p.addr.IsValid() {
			heading = "Туннель и локальный прокси за сеанс"
		}
		status := note("Получаем данные сервера…")
		list := container.NewVBox(note(heading), total.label, widget.NewSeparator(), note("Без прокси · входит в общий объём"), direct.label, status)
		all, _ := readChoice(p.dir)
		s := u.active.s
		parts := queueRows(s, all[s.Revision])
		for section, group := range parts {
			for _, row := range group {
				r := &reading{label: note("—")}
				outlets[row.id] = r
				list.Add(widget.NewSeparator())
				name := row.name
				if section == 2 {
					name += " · вне очереди"
				}
				list.Add(note(name))
				list.Add(r.label)
			}
		}
		list.Add(note("Разбивка с открытия экрана. Выходы учитывают данные приложений, туннель включает заголовки IP."))
		body = list
		if ctx.Err() == nil {
			go watchTraffic(ctx, u.active.c, status, outlets)
		}
	}
	if ctx.Err() != nil {
		return body
	}
	go func() {
		last := time.Now()
		timer := time.NewTicker(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				now := time.Now()
				sample, local := p.totals()
				dt := now.Sub(last)
				last = now
				local.Down -= baseline.Down
				local.Up -= baseline.Up
				fyne.Do(func() {
					if ctx.Err() != nil {
						return
					}
					total.update(sample, dt)
					if details {
						direct.update(local, dt)
						for _, r := range outlets {
							if r.ready && time.Since(r.refreshed) > 3*time.Second {
								r.update(r.last, 0)
								r.ready = false
							}
						}
					}
				})
			}
		}
	}()
	return body
}

// Collect per-exit data only while the detail page is visible. Never use
// local wall time to derive rates from the server's monotonic timestamps.
func watchTraffic(ctx context.Context, c device.Client, status *widget.Label, outlets map[string]*reading) {
	var last int64
	first := true
	_ = c.WatchOutlets(ctx, func(f device.OutletSample) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		dt := time.Duration(0)
		if !first && f.Millis > last && f.Millis-last <= 3000 {
			dt = time.Duration(f.Millis-last) * time.Millisecond
		}
		first = false
		last = f.Millis
		fyne.Do(func() {
			if ctx.Err() != nil {
				return
			}
			status.SetText("Выходы сервера")
			for id, r := range outlets {
				if v, ok := f.Rows[id]; ok {
					r.update(v, dt)
				} else {
					r.ready = false
					r.label.SetText("—")
				}
			}
		})
		return ctx.Err()
	})
	if ctx.Err() == nil {
		fyne.Do(func() {
			if ctx.Err() != nil {
				return
			}
			status.SetText("Нет данных сервера. Откройте раздел заново для повтора.")
			for _, r := range outlets {
				r.ready = false
				r.label.SetText("—")
			}
		})
	}
}
