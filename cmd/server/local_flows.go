package main

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
)

type localEntry struct {
	row  *event
	seen time.Time
}

var localNIC = regexp.MustCompile(`^(en|wlan|eth|rmnet_data|rmnet)[0-9]{1,5}$`)
var localFailures = map[string]string{
	"interface": "Нет доступного интерфейса устройства",
	"dns":       "Ошибка DNS на устройстве",
	"dial":      "Ошибка прямого подключения с устройства",
}

// The client may report metadata about its own local rules only. The server
// derives the source, rule and exit itself and never dials reported targets.
func (c *console) localFlows(w http.ResponseWriter, req *http.Request, actor registration) {
	var batch []device.LocalReport
	if req.Method != "POST" || req.Host != device.ServerName || req.Header.Get("Origin") != "" || req.ContentLength <= 0 || req.ContentLength > 65536 || decode(w, req, &batch) != nil || len(batch) == 0 || len(batch) > 24 {
		http.Error(w, "неверный отчёт устройства", 400)
		return
	}
	policy := actor.profile().effective(c.config())
	for _, r := range batch {
		if g, ok := policy.localGrant(r); ok {
			c.history.receiveLocal(actor.ID, r, g, time.Now())
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (e enrollment) localGrant(r device.LocalReport) (grant, bool) {
	if !flowPattern.MatchString(r.ID) || !device.AppName.MatchString(r.App) || !r.Identity.ValidFor(r.App) ||
		r.Up < 0 || r.Down < 0 || r.Up > 1<<50 || r.Down > 1<<50 ||
		r.Failure != "" && (!r.Ended || localFailures[r.Failure] == "") ||
		r.Failure != "interface" && !localNIC.MatchString(r.Interface) || r.Failure == "interface" && r.Interface != "" {
		return grant{}, false
	}
	if r.DNS != "" {
		if a, err := netip.ParseAddr(r.DNS); err != nil || a.Zone() != "" {
			return grant{}, false
		}
	}
	g, ok := e.selectProcess(r.Target, r.App, r.Network, r.Identity)
	if g.DirectStep != nil {
		g.LocalInterface = g.DirectStep.Interface
	}
	if !ok || g.LocalInterface == "" {
		return grant{}, false
	}
	if r.Failure == "" {
		addr, err := netip.ParseAddrPort(r.Remote)
		host, port, _ := net.SplitHostPort(r.Target)
		literal, _ := netip.ParseAddr(host)
		_, remotePort, _ := net.SplitHostPort(r.Remote)
		a := addr.Addr()
		if err != nil || a.Zone() != "" || a.Is6() != (r.Network[3] == '6') || port != remotePort || literal.IsValid() && literal != a ||
			!(device.ExternalIPv4(a) || device.Public6(a) || g.Private && a.IsPrivate() && !a.Is4In6() && !device.Virtual6.Contains(a)) {
			return grant{}, false
		}
	} else if r.Remote != "" {
		return grant{}, false
	}
	return g, true
}

// A crashed client cannot leave active rows indefinitely.
func (h *history) expireLocal(now time.Time) {
	for key, entry := range h.localFlows {
		if now.Sub(entry.seen) > 45*time.Second {
			h.finishLocked(entry.row, errors.New("устройство перестало сообщать о соединении"))
			delete(h.localFlows, key)
		}
	}
}
func (h *history) receiveLocal(source string, r device.LocalReport, g grant, now time.Time) {
	h.Lock()
	defer h.Unlock()
	h.expireLocal(now)
	if h.localFlows == nil {
		h.localFlows = make(map[string]localEntry)
	}
	key := source + "/" + r.ID
	row := h.localFlows[key].row
	if row == nil {
		if len(h.localFlows) >= 1024 {
			return
		}
		if h.active == nil {
			h.active = make(map[int]*event)
		}
		h.next++
		row = &event{ID: h.next, Start: now.UnixMilli(), Target: r.Target, Network: r.Network, Application: r.App, AppIdentity: r.Identity,
			Client: source + " · " + r.App, Source: source, Rule: g.Rule, Condition: strings.TrimSuffix(g.Address, ":0"), Via: "@device", DNS: r.DNS,
			Result: exits.Result{Exit: "@device", Device: r.Interface, Remote: r.Remote, Path: []string{"Устройство", map[string]string{"auto": "Авто", "wifi": "Wi-Fi", "ethernet": "Ethernet"}[g.LocalInterface]}}}
		if g.AppOnly() {
			row.Condition = "Любой адрес"
		}
		if g.App != "" {
			row.Condition += " · " + g.App
		}
		h.active[row.ID] = row
	}
	if row.Target != r.Target || row.Network != r.Network || row.Application != r.App || row.Remote != r.Remote || r.Up < row.Up || r.Down < row.Down {
		return
	}
	h.sent += r.Up - row.Up
	h.received += r.Down - row.Down
	row.Up, row.Down = r.Up, r.Down
	if r.Ended {
		row.Error = localFailures[r.Failure]
		h.finishLocked(row, nil)
		delete(h.localFlows, key)
	} else {
		h.localFlows[key] = localEntry{row, now}
	}
}
