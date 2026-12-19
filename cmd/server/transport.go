package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"multipassport.local/v2/internal/control"
	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/peerroute"
)

// The editor never accepts executable paths, service names or verification flags.
type transportEdit struct {
	Transport string  `json:"transport"`
	WiFiOnly  *bool   `json:"wifiOnly,omitempty"`
	Peer      *string `json:"peer,omitempty"`
}

func editTransports(cfg exits.Config, edits map[string]transportEdit) error {
	for id, edit := range edits {
		e, ok := cfg.Exits[id]
		if ok && e.SystemTransport() && edit.Peer == nil {
			if edit.Transport == "" && (edit.WiFiOnly == nil || !*edit.WiFiOnly) {
				e.Service, e.Transport, e.WiFiOnly = "", "", false
				cfg.Exits[id] = e
				continue
			}
			e.Service = strings.TrimPrefix(e.AutoLink, "unit:")
		}
		if !ok || e.Type != "vpn" || e.HTTPProxy != "" || e.Service == "" {
			return fmt.Errorf("нельзя менять транспорт выхода %s", id)
		}
		parent, ok := cfg.Exits[edit.Transport]
		if !ok || edit.Transport == "" {
			return fmt.Errorf("%s — выберите физический выход или VPN", id)
		}
		if e.GatewayClient != "" && (edit.Transport != e.Transport || edit.Peer != nil || (edit.WiFiOnly != nil && *edit.WiFiOnly != e.WiFiOnly)) {
			return fmt.Errorf("%s — путь до шлюза закреплён системной службой", id)
		}
		if edit.Peer != nil {
			if e.Peer == "" || *edit.Peer == "" {
				return fmt.Errorf("%s — нельзя менять способ проверки шлюза", id)
			}
			e.Peer = *edit.Peer
		}
		if edit.WiFiOnly != nil {
			e.WiFiOnly = *edit.WiFiOnly
		}
		if e.WiFiOnly && parent.Type != "physical" {
			return fmt.Errorf("%s — для ограничения Wi-Fi нужен физический выход", id)
		}
		e.Transport = edit.Transport
		cfg.Exits[id] = e
	}
	// exits.Load validates the complete candidate graph, after all edits.
	return nil
}

func vpnLock() (*os.File, error) {
	f, err := os.OpenFile(control.Socket()+".reconnect", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, fmt.Errorf("другая операция VPN уже выполняется")
	}
	return f, nil
}

type transportReport struct {
	Edits    map[string]transportEdit `json:"edits,omitempty"`
	Peer     *peerroute.Result        `json:"peerRoute,omitempty"`
	Revision string                   `json:"revision"`
	Paths    []exits.State            `json:"paths"`
}

// Inventory includes the real upstream interfaces. Run it outside the config
// lock so that confirming a draft never stalls existing clients.
func (c *console) preview(ctx context.Context, ch changes) (transportReport, error) {
	ch.Apply = false
	cfg, err := c.configureDraft(&ch)
	if err != nil {
		return transportReport{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	states, err := cfg.Inventory(ctx)
	if err != nil {
		return transportReport{}, err
	}
	report := transportReport{Revision: cfg.Revision(), Edits: ch.Transports}
	if _, edited := ch.Transports[c.peerID]; edited && c.route != nil {
		res := c.route.Sync(cfg, true)
		if res.Error != "" {
			return transportReport{}, fmt.Errorf("маршрут до шлюза — %s", res.Error)
		}
		report.Peer = &res
	}
	for _, s := range states {
		chain, err := cfg.Chain(s.ID)
		if err != nil {
			return transportReport{}, err
		}
		if slices.ContainsFunc(chain, func(id string) bool {
			_, changed := ch.Transports[id]
			_, edited := ch.ExitEdits[id]
			return changed || edited
		}) {
			report.Paths = append(report.Paths, s)
		}
	}
	return report, nil
}

// Keep the lease alive and refresh it if Linux changes the uplink. Hold
// the read lock across Sync so an old snapshot cannot undo a confirmed edit.
func (c *console) maintainPeer(ctx context.Context) {
	tick := time.NewTicker(4 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.mu.RLock()
			if ctx.Err() == nil {
				lease := c.cfg
				if c.trial != nil {
					lease = *c.trial
				}
				c.route.Sync(lease, false)
			}
			c.mu.RUnlock()
		}
	}
}
