package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"multipassport.local/v2/internal/device"
)

type serverInfo struct {
	Name     string `json:"name"`
	External string `json:"external"`
}

func (b *registry) infoPath() string { return filepath.Join(filepath.Dir(b.path), "server-info.json") }

func (b *registry) loadInfo() error {
	data, err := os.ReadFile(b.infoPath())
	if os.IsNotExist(err) {
		// Old installations stored the same public endpoint per registration.
		// Never guess when different addresses were in use.
		for _, r := range b.records {
			if r.Removed || !r.External || r.ExternalAddress == "" {
				continue
			}
			if b.info.External != "" && b.info.External != r.ExternalAddress {
				b.info.External = ""
				break
			}
			b.info.External = r.ExternalAddress
		}
		if b.info.External != "" {
			b.applyInfo(b.info)
		}
		return nil
	}
	if err != nil {
		return err
	}
	var v serverInfo
	if err = json.Unmarshal(data, &v); err != nil {
		return err
	}
	if err = b.validateInfo(v); err != nil {
		return err
	}
	b.applyInfo(v)
	return nil
}

func (b *registry) validateInfo(v serverInfo) error {
	if !device.ValidServerName(v.Name) {
		return errors.New("укажите название сервера до 48 символов")
	}
	if v.External != "" {
		_, err := (registration{External: true, ExternalOnly: true, ExternalAddress: v.External}).invitationTargets()
		return err
	}
	for _, r := range b.records {
		if !r.Removed && r.External && r.ExternalAddress != "" {
			return errors.New("сначала отключите внешний доступ у устройств")
		}
	}
	return nil
}

func (b *registry) applyInfo(v serverInfo) {
	b.info = v
	for id, r := range b.records {
		if r.Removed || !r.External || r.ExternalAddress == v.External {
			continue
		}
		r.ExternalAddress = v.External
		b.records[id] = r
		delete(b.invites, id)
	}
}

func (c *console) serverInfo() serverInfo {
	v := serverInfo{}
	if c.clients != nil {
		v = c.clients.info
	}
	if v.Name == "" {
		v.Name = c.hostname
	}
	if !device.ValidServerName(v.Name) {
		v.Name = "MultiPassport"
	}
	return v
}

func (c *console) updateInfo(next serverInfo) (serverInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.clients
	next.Name = strings.TrimSpace(next.Name)
	next.External = strings.TrimSpace(next.External)
	if b == nil || b.primary == "" {
		return serverInfo{}, errors.New("вход устройств выключен")
	}
	if err := b.validateInfo(next); err != nil {
		return serverInfo{}, err
	}
	data, err := json.Marshal(next)
	if err != nil {
		return serverInfo{}, err
	}
	if err = writeAtomic(b.infoPath(), data); err != nil {
		return serverInfo{}, err
	}
	b.applyInfo(next)
	return next, nil
}

// Called under the registry lock, only on a successful pinned pairing or mTLS session.
func (c *console) advertise(w http.ResponseWriter, r registration) {
	targets, err := r.invitationTargets()
	if err != nil {
		return
	}
	// Old external registrations without a published WAN may have local overrides.
	if r.External && r.ExternalAddress == "" {
		targets = nil
	}
	data, _ := json.Marshal(device.ServerInfo{Name: c.serverInfo().Name, Addresses: targets})
	w.Header().Set(device.ServerInfoHeader, base64.RawURLEncoding.EncodeToString(data))
}
