package main

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"multipassport.local/v2/internal/exits"
)

// An automatic identity must match live kernel inventory before binding.
// The editor cannot choose an executable or change the verification policy.
type exitEdit struct {
	AutoLink string `json:"autoLink,omitempty"`
	Physical bool   `json:"physical,omitempty"`
	Action   string `json:"action"`
	Kind     string `json:"kind,omitempty"`
	Device   string `json:"device,omitempty"`
	Address  string `json:"address,omitempty"`
	Peer     string `json:"peer,omitempty"`
}

type exitCandidate struct {
	DirectVerified bool           `json:"directVerified,omitempty"`
	Endpoint       *setupEndpoint `json:"endpoint,omitempty"`
	AutoLink       string         `json:"autoLink,omitempty"`
	Physical       bool           `json:"physical,omitempty"`
	Unit           string         `json:"unit,omitempty"`
	Tunnel         string         `json:"tunnel,omitempty"`
	Warning        string         `json:"warning,omitempty"`
	Kind           string         `json:"kind"`
	Name           string         `json:"name"`
	Device         string         `json:"device,omitempty"`
	Address        string         `json:"address,omitempty"`
	Peer           string         `json:"peer,omitempty"`
}

var tunnelName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
var exitID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

func unicast4(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast()
}

func (q exitEdit) bind(e exits.Exit, physical string, adding bool) (exits.Exit, error) {
	if adding {
		e = exits.Exit{Type: "vpn", Transport: physical}
	}
	invalid := func() (exits.Exit, error) {
		return exits.Exit{}, fmt.Errorf("проверьте тип VPN, интерфейс и IPv4")
	}
	if e.Type != "vpn" || e.HTTPProxy != "" {
		return invalid()
	}
	if q.Kind != "auto" && (q.AutoLink != "" || q.Physical) {
		return invalid()
	}
	switch q.Kind {
	case "auto":
		if q.Device+q.Address+q.Peer != "" || q.AutoLink == "" || e.GatewayClient != "" || e.Peer != "" || e.VerifyPeerLog || e.NMConnection != "" {
			return invalid()
		}
		if !adding && (q.Physical != (e.Transport != "") || e.Service != "" && q.AutoLink != "unit:"+e.Service) {
			return invalid()
		}
		if adding && !q.Physical {
			e.Transport = ""
		}
		if q.Physical {
			if physical == "" || !strings.HasPrefix(q.AutoLink, "unit:") {
				return invalid()
			}
			e.Service = strings.TrimPrefix(q.AutoLink, "unit:")
		}
		e.AutoLink = q.AutoLink
		e.Device, e.Address = "", ""
	case "manual":
		byName := tunnelName.MatchString(q.Device) && q.Device != "lo" && q.Address == ""
		byIP := q.Device == "" && unicast4(q.Address)
		if e.Service != "" || e.Transport != "" && !adding || q.Peer != "" || !(byName || byIP) {
			return invalid()
		}
		// No claim about an unmanaged tunnel's upstream. It forms its own chain.
		e.Transport = ""
		e.AutoLink = ""
		e.Device, e.Address = q.Device, q.Address
	default:
		return q.bindLegacy(e, physical, adding)
	}
	return e, nil
}

func (c *console) editExits(cfg exits.Config, ch *changes) error {
	if len(ch.ExitEdits) == 0 {
		return nil
	}
	if ch.Routing == nil {
		return fmt.Errorf("для изменения выходов нужен черновик маршрутизации")
	}
	physical := ""
	for id, e := range cfg.Exits {
		if e.Type == "physical" && (physical == "" || id < physical) {
			physical = id
		}
	}
	var detected []exitCandidate
	for id, q := range ch.ExitEdits {
		old, exists := cfg.Exits[id]
		if q.Action == "remove" {
			if !exists || old.Type != "vpn" || id == c.peerID || old.GatewayHost != "" {
				return fmt.Errorf("нельзя удалить системный или управляемый выход %s", id)
			}
			delete(cfg.Exits, id)
			continue
		}
		adding := q.Action == "add"
		invalidID := !exitID.MatchString(id) || id == "constructor" || id == "prototype" || id == "auto"
		if (!adding && q.Action != "update") || adding == exists || (adding && invalidID) || id == c.peerID {
			return fmt.Errorf("нельзя изменить выход %s", id)
		}
		if adding && ch.Probes[id] == "" {
			return fmt.Errorf("укажите контрольный сайт")
		}
		if q.Kind == "auto" {
			if detected == nil {
				detected = discoverExits(context.Background())
			}
			matched := false
			for _, item := range detected {
				if item.Kind == "auto" && item.AutoLink == q.AutoLink && (!q.Physical || item.Physical) {
					matched = true
					for k, v := range cfg.Exits {
						if k == id || ch.ExitEdits[k].Action == "remove" {
							continue
						}
						if v.Device == item.Device || v.Address != "" && v.Address == item.Address || v.Service != "" && v.Service == item.Unit || v.NMConnection != "" && strings.ReplaceAll(v.NMConnection, "{device}", item.Device) == item.Name {
							return fmt.Errorf("туннель уже используется выходом %s", k)
						}
					}
				}
			}
			if !matched {
				return fmt.Errorf("туннель изменился или недоступен. Обновите список подключений")
			}
		}
		e, err := q.bind(old, physical, adding)
		if err != nil {
			return fmt.Errorf("%s — %w", id, err)
		}
		cfg.Exits[id] = e
	}
	if len(cfg.Exits) > 128 && len(cfg.Exits) > len(c.cfg.Exits) {
		return fmt.Errorf("слишком много выходов")
	}
	for id, q := range ch.ExitEdits {
		e := cfg.Exits[id]
		for other, v := range cfg.Exits {
			if id == other {
				continue
			}
			if q.Action == "remove" {
				if v.Transport == id {
					return fmt.Errorf("выход используется как транспорт для %s", other)
				}
				continue
			}
			if e.AutoLink != "" && e.AutoLink == v.AutoLink || e.Device != "" && e.Device == v.Device ||
				e.Address != "" && e.Address == v.Address ||
				e.NMConnection != "" && e.NMConnection == v.NMConnection ||
				e.Service != "" && e.Service == v.Service {
				return fmt.Errorf("туннель уже используется выходом %s", other)
			}
		}
	}
	return nil
}
