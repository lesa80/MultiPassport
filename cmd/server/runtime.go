package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"multipassport.local/v2/internal/device"
	"net/http"
	"strings"
	"time"
)

// Ephemeral reports and single-use jobs only. Never put reports in clients.json.
type Diagnostics struct {
	Runtime      *device.Runtime      `json:"runtime,omitempty"`
	Updated      int64                `json:"updated,omitempty"`
	Checked      int64                `json:"checked,omitempty"`
	Results      []device.CheckResult `json:"results,omitempty"`
	PendingUntil int64                `json:"pendingUntil,omitempty"`
	ticket       string
	sent         bool
}

func validateSettings(r registration) error {
	s := r.Settings
	if s == nil {
		return nil
	}
	if s.UDP != "" && s.UDP != "rules" && s.UDP != "all" || s.UDP == "all" && s.Scope != "full" || s.Scope == "proxy" && (s.IPv6 || s.UDP != "") {
		return errors.New("проверьте режимы UDP и IPv6")
	}
	switch s.Scope {
	case "proxy":
		if !s.Proxy || s.Recover || s.Resume {
			return errors.New("для режима прокси отключите параметры TUN")
		}
	case "full", "scoped":
		if len(r.Checks) == 0 {
			return errors.New("для этого режима разрешите TUN и укажите контрольные адреса")
		}
		if s.Scope == "full" && r.Public == "" {
			return errors.New("для полного режима разрешите публичный TCP")
		}
	default:
		return errors.New("неизвестный режим клиента")
	}
	return nil
}

// Caller holds c.mu. No target, command, or URL is supplied by the browser.
func (c *console) queueCheck(r registration, network string) (any, error) {
	p := c.clients.seen[r.ID]
	now := time.Now()
	if r.Blocked || len(r.Certificate) == 0 || len(r.Checks) == 0 || p.Runtime == nil || p.Updated < now.Add(-40*time.Second).UnixMilli() || p.Runtime.State != "connected" {
		return nil, errors.New("требуется подключённый клиент с контрольными адресами")
	}
	if p.PendingUntil > now.UnixMilli() || p.Checked > now.Add(-10*time.Second).UnixMilli() {
		return nil, errors.New("проверка уже запущена или недавно завершена")
	}
	if network == "" {
		network = "tcp4"
	}
	if !device.ValidNetwork(network) {
		return nil, errors.New("неизвестный протокол")
	}
	if network != "tcp4" {
		if r.Settings == nil || r.Settings.Scope == "proxy" || network[3] == '6' && (!r.Settings.IPv6 || !p.Runtime.IPv6) || network[:3] == "udp" && (r.Settings.UDP == "" || p.Runtime.UDP == "") {
			return nil, errors.New("протокол не включён на устройстве")
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	p.ticket = network + "." + hex.EncodeToString(nonce[:])
	p.sent = false
	p.PendingUntil = now.Add(60 * time.Second).UnixMilli()
	c.clients.seen[r.ID] = p
	return map[string]string{"id": r.ID}, nil
}

func (c *console) runtime(w http.ResponseWriter, req *http.Request, actor registration) {
	var report device.Runtime
	if req.Method != "POST" || req.Host != device.ServerName || req.Header.Get("Origin") != "" || req.ContentLength <= 0 || req.ContentLength > 8192 || decode(w, req, &report) != nil {
		http.Error(w, "неверный отчёт", 400)
		return
	}
	token, err := c.storeReport(actor, report)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"ticket": token})
}

func (c *console) storeReport(actor registration, report device.Runtime) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.clients
	r, ok := b.records[actor.ID]
	if !ok || r.Removed || r.Blocked || len(r.Certificate) == 0 || r.Serial != actor.Serial || !bytes.Equal(r.Certificate, actor.Certificate) {
		return "", errors.New("устаревшая привязка")
	}
	if (report.UDP != "" && report.UDP != "all" && report.UDP != "rules") || (report.Scope != "full" && report.Scope != "scoped" && report.Scope != "proxy") || (report.State != "connected" && report.State != "waiting" && report.State != "off" && report.State != "failed") || len(report.Interface) > 32 || len(report.Build) > 24 || report.Domains < 0 || report.Domains > 65535 {
		return "", errors.New("неверное состояние клиента")
	}
	now := time.Now().UnixMilli()
	p := b.seen[r.ID]
	if report.Ticket != "" || len(report.Results) > 0 {
		if !p.sent || report.Ticket == "" || p.ticket != report.Ticket || now > p.PendingUntil || len(report.Results) != len(r.Checks) {
			return "", errors.New("проверка устарела")
		}
		network, _, _ := strings.Cut(p.ticket, ".")
		policy := r.profile().effective(c.cfg)
		for i, result := range report.Results {
			if result.Skipped != "" || (result.Network != network && !(network == "tcp4" && result.Network == "")) || result.Target != r.Checks[i] || result.Millis < 0 || result.Millis > 60000 {
				return "", errors.New("неверный результат")
			}
			if result.Error != "" && result.Exit == "" {
				if _, ok := policy.selectNetwork(result.Target, "mpcapture", network); !ok {
					report.Results[i] = device.CheckResult{Target: result.Target, Network: network, Skipped: "Нет разрешающего правила для этого протокола и приложения"}
				}
			}
		}
		p.Results = report.Results
		p.Checked = now
		p.ticket, p.PendingUntil, p.sent = "", 0, false
	} else {
		p.Runtime = &report
		p.Updated = now
	}
	var token string
	if p.PendingUntil > now && !p.sent && report.State == "connected" {
		token, p.sent = p.ticket, true
	}
	b.seen[r.ID] = p
	return token, nil
}
