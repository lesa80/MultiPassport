package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
)

// Device is the immutable rule scope. Label can change independently.
func (r registration) tunAllowed() bool { return r.TUN || len(r.Checks) > 0 }

type registration struct {
	QueueOff map[string]int `json:"queueOff,omitempty"`
	// A nil queue inherits. A non-nil empty queue is deliberately closed.
	DeviceQueue     []string               `json:"deviceQueue"`
	UseShared       bool                   `json:"useShared,omitempty"` // explicit reset of a pre-queues binding
	InterfaceAccess *interfaceAccess       `json:"interfaceAccess,omitempty"`
	TUN             bool                   `json:"tun,omitempty"`
	RulesOnly       []string               `json:"rulesOnly,omitempty"`
	LocalSections   bool                   `json:"localSections,omitempty"`
	LocalGroups     bool                   `json:"localGroups"`
	Settings        *device.ClientSettings `json:"settings,omitempty"`
	ExternalOnly    bool                   `json:"externalOnly,omitempty"`
	ExternalAddress string                 `json:"externalAddress,omitempty"`
	ExternalPanel   bool                   `json:"externalPanel"`
	Role            string                 `json:"role"`
	ID              string                 `json:"id"`
	Label           string                 `json:"label"`
	Listen          string                 `json:"listen"`
	Source          string                 `json:"source"`
	Public          string                 `json:"public"`
	Private         bool                   `json:"private"`
	External        bool                   `json:"external"`
	Blocked         bool                   `json:"blocked"`
	Checks          []string               `json:"checks"`
	Revision        string                 `json:"revision"`
	Certificate     []byte                 `json:"certificate,omitempty"`
	Imported        bool                   `json:"imported,omitempty"`
	Removed         bool                   `json:"removed,omitempty"`
	Serial          uint64                 `json:"serial"`
}
type invitation struct {
	hash  [32]byte
	until time.Time
}
type presence struct {
	ClientQueue   []string `json:"clientQueue"`
	queueRevision string
	Diagnostics
	Version string `json:"version"`
	Mode    string `json:"mode"`
	LastTun int64  `json:"-"`
}
type deviceTotals struct {
	Last   int64  `json:"last"`
	IP     string `json:"ip"`
	Total  int64  `json:"total"`
	Errors int64  `json:"errors"`
	Down   int64  `json:"down"`
	Up     int64  `json:"up"`
}
type clientInfo struct {
	registration
	presence
	deviceTotals
	Active  int   `json:"active"`
	Paired  bool  `json:"paired"`
	Online  bool  `json:"online"`
	Expires int64 `json:"expires,omitempty"`
	ValidTo int64 `json:"validTo,omitempty"`
}
type registry struct {
	info      serverInfo
	path      string
	records   map[string]registration
	invites   map[string]invitation
	seen      map[string]presence
	connected map[net.Conn]string
	servers   map[string][]byte
	legacy    []enrollment
	primary   string
	slots     map[string]chan struct{}
}

func (r registration) profile() enrollment {
	queue := r.DeviceQueue
	if queue == nil && !r.UseShared && r.InterfaceAccess != nil {
		queue = append([]string{}, r.InterfaceAccess.Queue...)
	}
	return enrollment{serial: r.Serial, queue: queue, queueOff: r.QueueOff, access: r.InterfaceAccess, tun: r.tunAllowed(), settings: r.Settings, Device: r.ID, Source: r.Source, Listen: r.Listen, Checks: r.Checks, BindingRevision: r.Revision, PublicTCP: r.Public, allowPrivate: r.Private, localGroups: r.LocalGroups, localSections: r.LocalSections, rulesOnly: r.RulesOnly, managed: true, external: r.External, externalOnly: r.ExternalOnly, externalPanel: r.ExternalPanel}
}
func (b *registry) profiles(cfg exits.Config, records map[string]registration) ([]enrollment, error) {
	result := slices.Clone(b.legacy)
	labels := map[string]bool{}
	for id, r := range records {
		if r.Removed {
			continue
		}
		if _, err := r.invitationTargets(); err != nil {
			return nil, err
		}
		if err := validateSettings(r); err != nil {
			return nil, err
		}
		if !validRole(r.Role) {
			return nil, errors.New("неизвестная роль устройства")
		}
		if _, ok := b.servers[r.Listen]; !ok {
			return nil, fmt.Errorf("нет адреса сервера для %s", id)
		}
		if r.ID != id || !device.AppName.MatchString(r.Label) || strings.TrimSpace(r.Label) == "" || labels[strings.ToLower(r.Label)] {
			return nil, errors.New("укажите уникальное имя устройства без спецсимволов")
		}
		labels[strings.ToLower(r.Label)] = true
		if len(r.Certificate) > 0 {
			if _, err := x509.ParseCertificate(r.Certificate); err != nil {
				return nil, err
			}
		}
		p := r.profile()
		p.pending = len(r.Certificate) == 0
		result = append(result, p)
	}
	return result, validateDevices(cfg, result)
}

func loadClients(path string, cfg exits.Config, files []string, profiles []enrollment, standalone string, check bool) (*registry, []enrollment, error) {
	b := &registry{path: filepath.Join(filepath.Dir(path), "clients.json"), records: map[string]registration{}, invites: map[string]invitation{}, seen: map[string]presence{}, connected: map[net.Conn]string{}, servers: map[string][]byte{}, slots: map[string]chan struct{}{}}
	data, err := os.ReadFile(b.path)
	if err == nil {
		if json.Unmarshal(data, &b.records) != nil || b.records == nil {
			return nil, nil, errors.New("повреждён реестр клиентов")
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, err
	}
	if standalone != "" {
		addr, e := netip.ParseAddrPort(standalone)
		if e != nil || !addr.Addr().Is4() || !addr.Addr().IsPrivate() || addr.Port() < 1024 {
			return nil, nil, errors.New("нужен частный адрес IPv4 и порт от 1024 для устройств")
		}
		b.primary = standalone
		b.servers[standalone] = nil
		identity := filepath.Join(filepath.Dir(path), "clients.pem")
		if _, err := os.Stat(identity); os.IsNotExist(err) && !check {
			if _, err := os.Stat(b.path); err == nil {
				return nil, nil, errors.New("нет серверного ключа реестра")
			}
			if err := device.Generate(identity, true); err != nil {
				return nil, nil, err
			}
		}
		if !check {
			tc, err := device.ServerTLS(identity)
			if err != nil {
				return nil, nil, err
			}
			b.servers[standalone] = tc.Certificates[0].Certificate[0]
		}
	}
	for i, p := range profiles {
		if len(p.Grants) > 0 {
			b.legacy = append(b.legacy, p)
			continue
		}
		dir := filepath.Dir(files[i])
		tc, err := device.TLS(filepath.Join(dir, "identity.pem"), filepath.Join(dir, "client.crt"), true)
		if err != nil {
			return nil, nil, err
		}
		if b.primary == "" {
			b.primary = p.Listen
		}
		if _, ok := b.servers[p.Listen]; ok {
			return nil, nil, errors.New("повтор порта сервера")
		}
		b.servers[p.Listen] = tc.Certificates[0].Certificate[0]
		if prev, ok := b.records[p.Device]; ok {
			if !prev.Imported || prev.Listen != p.Listen {
				return nil, nil, errors.New("конфликт импортированной привязки")
			}
			continue
		}
		if err := p.validate(cfg); err != nil {
			return nil, nil, err
		}
		peer, err := device.ReadPeer(filepath.Join(dir, "client.crt"))
		if err != nil {
			return nil, nil, err
		}
		b.records[p.Device] = registration{ID: p.Device, Label: p.Device, Listen: p.Listen, Source: p.Source, Public: p.PublicTCP, Checks: p.Checks, Revision: p.revision(cfg), Imported: true, Certificate: peer.Raw, Serial: 1}
	}
	for id, r := range b.records {
		if r.Role == "" {
			r.Role = roleClient
			b.records[id] = r
		}
	}
	if err := b.loadInfo(); err != nil {
		return nil, nil, err
	}
	all, err := b.profiles(cfg, b.records)
	return b, all, err
}

type clientChange struct {
	DeviceQueue                           []string
	QueueOff                              map[string]int
	UseShared                             bool
	InterfaceAccess                       *interfaceAccess
	InheritAccess                         bool
	AccessRevision                        string
	TUN                                   *bool
	RulesOnly                             []string
	LocalGroups, LocalSections            *bool
	Network                               string
	Settings                              *device.ClientSettings
	Action, ID, Label, Source, Role       string
	Public, Private                       bool
	External, ExternalPanel, ExternalOnly *bool
	ExternalAddress                       *string
	Checks                                []string
	Serial                                uint64
}

func (c *console) saveClients(next map[string]registration) error {
	b := c.clients
	profiles, err := b.profiles(c.cfg, next)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err = writeAtomic(b.path, data); err != nil {
		return err
	}
	b.records = next
	c.devices = profiles
	return nil
}

func (c *console) manageClient(q clientChange) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.clients
	if b == nil || b.primary == "" {
		return nil, errors.New("сервер запущен без управляемого входа устройств")
	}
	q.Label = strings.TrimSpace(q.Label)
	r, ok := b.records[q.ID]
	if q.Action == "create" {
		if q.Label == "" || !device.AppName.MatchString(q.Label) {
			return nil, errors.New("укажите имя устройства")
		}
		id := q.Label
		for i := 2; b.records[id].ID != ""; i++ {
			id = fmt.Sprintf("%s (%d)", q.Label, i)
		}
		r = registration{Role: roleClient, ID: id, Label: q.Label, Listen: b.primary}
	} else if !ok || r.Removed || q.Serial != r.Serial {
		return nil, errors.New("данные устройства изменились, обновите страницу")
	}
	next := maps.Clone(b.records)
	result := map[string]any{"id": r.ID}
	disconnect := false
	var pending invitation
	switch q.Action {
	case "queue":
		if q.AccessRevision != c.cfg.Revision() || q.UseShared != (q.DeviceQueue == nil) || q.LocalGroups == nil {
			return nil, errors.New("обновите список интерфейсов и укажите порядок")
		}
		r.DeviceQueue = slices.Clone(q.DeviceQueue)
		r.QueueOff = maps.Clone(q.QueueOff)
		r.UseShared = q.UseShared && r.InterfaceAccess != nil
		r.LocalGroups = *q.LocalGroups
		if q.LocalSections != nil {
			r.LocalSections = *q.LocalSections
		}
	case "create", "edit":
		if q.Role != "" {
			r.Role = q.Role
		}
		r.Label = q.Label
		r.Source = strings.TrimSpace(q.Source)
		r.Private = q.Private
		if q.LocalGroups != nil {
			r.LocalGroups = *q.LocalGroups
		}
		if q.RulesOnly != nil {
			for i, id := range q.RulesOnly {
				if c.cfg.Groups[id] == nil || slices.Contains(q.RulesOnly[:i], id) {
					return nil, errors.New("проверьте список групп только для правил")
				}
			}
			r.RulesOnly = slices.Clone(q.RulesOnly)
		}
		if q.InheritAccess || q.InterfaceAccess != nil {
			if q.AccessRevision != c.cfg.Revision() || q.InheritAccess && q.InterfaceAccess != nil {
				return nil, errors.New("обновите схему интерфейсов перед сохранением")
			}
			r.InterfaceAccess = q.InterfaceAccess
		}
		if q.External != nil {
			r.External = *q.External
		}
		if q.ExternalOnly != nil {
			r.ExternalOnly = *q.ExternalOnly
		}
		if r.External {
			if b.info.External != "" {
				r.ExternalAddress = b.info.External
			} else if q.ExternalAddress != nil && strings.TrimSpace(*q.ExternalAddress) != "" {
				return nil, errors.New("задайте внешний адрес в настройках сервера")
			} else if (!ok || !b.records[r.ID].External) && q.External != nil {
				return nil, errors.New("сначала задайте внешний адрес в настройках сервера")
			}
		}
		if q.ExternalPanel != nil {
			r.ExternalPanel = *q.ExternalPanel
		}
		if !r.External {
			r.ExternalPanel = false
			r.ExternalAddress = ""
			r.ExternalOnly = false
		}
		r.Checks = q.Checks
		if q.TUN != nil {
			r.TUN = *q.TUN
			if !r.TUN {
				r.Checks = nil
			}
		} else {
			r.TUN = false // old editors express this grant through Checks
		}
		if ok && !r.tunAllowed() && b.records[r.ID].tunAllowed() {
			// Older clients index the first check unconditionally during capture.
			// Invalidate that session when the administrator disables TUN.
			r.Revision = fmt.Sprintf("%x", sha256.Sum256([]byte(r.Revision+fmt.Sprint(r.Serial))))
		}
		if !q.Public {
			r.Public = ""
		} else if r.Public == "" {
			r.Public = "default"
		}
		// Only a new device explicitly granted public TCP can use the queue on an empty server.
		if q.Action == "create" && r.Public != "" && r.tunAllowed() && len(c.cfg.Rules) == 0 {
			r.Settings = &device.ClientSettings{Scope: "full", Proxy: true, Recover: true, Resume: true}
		}
		if r.Settings != nil {
			policy := *r.Settings
			if !r.tunAllowed() {
				policy = device.ClientSettings{Scope: "proxy", Proxy: true}
			} else if r.Public == "" && policy.Scope == "full" {
				policy.Scope = "scoped"
				if policy.UDP == "all" {
					policy.UDP = "rules"
				}
			}
			r.Settings = &policy
		}
		if ok {
			old := b.records[r.ID]
			disconnect = !reflect.DeepEqual(old.InterfaceAccess, r.InterfaceAccess) || !slices.Equal(old.RulesOnly, r.RulesOnly) || old.ExternalOnly != r.ExternalOnly || old.ExternalPanel && !r.ExternalPanel || old.External && !r.External || r.Revision != old.Revision || r.Source != old.Source || old.Private && !r.Private || old.Public != "" && r.Public == ""
		}
	case "settings":
		if q.Settings == nil || r.Blocked {
			return nil, errors.New("проверьте параметры и состояние устройства")
		}
		settings := *q.Settings
		r.Settings = &settings
	case "diagnose":
		return c.queueCheck(r, q.Network)
	case "invite":
		if r.Blocked {
			return nil, errors.New("сначала разблокируйте устройство")
		}
	case "cancel":
	case "block":
		r.Blocked = true
		disconnect = true
	case "unblock":
		r.Blocked = false
	case "delete":
		if c.cfg.Routing != nil {
			for _, g := range c.cfg.Routing.RuleGroups {
				if g.Device == r.ID {
					return nil, errors.New("сначала расформируйте персональные группы правил")
				}
			}
		}
		for _, rule := range c.cfg.Rules {
			if rule.Device == r.ID {
				return nil, errors.New("сначала удалите или перенесите персональные правила")
			}
		}
		r = registration{ID: r.ID, Listen: r.Listen, Imported: r.Imported, Removed: true, Serial: r.Serial}
		disconnect = true
	default:
		return nil, errors.New("неизвестное действие")
	}
	if q.Action == "create" || q.Action == "invite" {
		targets, err := r.invitationTargets()
		if err != nil {
			return nil, err
		}
		result["addresses"] = targets
		code, hash, err := device.Invitation(strings.Join(targets, "\n"), b.servers[r.Listen])
		if err != nil {
			return nil, err
		}
		pending = invitation{hash, time.Now().Add(10 * time.Minute)}
		result["code"] = code
		result["expires"] = pending.until.UnixMilli()
	}
	if !r.LocalGroups {
		r.LocalSections = false
	}
	r.Serial++
	next[r.ID] = r
	if activeAdmin(b.records[r.ID]) && !activeAdmin(r) {
		another := false
		for _, other := range next {
			if activeAdmin(other) {
				another = true
				break
			}
		}
		if !another {
			return nil, errors.New("сначала назначьте администратора на другом привязанном устройстве")
		}
	}
	if err := c.saveClients(next); err != nil {
		return nil, err
	}
	if q.Action == "queue" || q.Action == "edit" {
		p := b.seen[r.ID]
		p.ClientQueue = nil
		b.seen[r.ID] = p
	}
	if q.Action == "edit" {
		p := b.seen[r.ID]
		p.Diagnostics = Diagnostics{Runtime: p.Runtime, Updated: p.Updated}
		b.seen[r.ID] = p
	}
	if q.Action != "settings" && q.Action != "queue" {
		delete(b.invites, r.ID)
	}
	if !pending.until.IsZero() {
		b.invites[r.ID] = pending
	}
	if disconnect {
		c.dropDevice(r.ID)
	}
	if r.Removed {
		delete(b.slots, r.ID)
		c.history.Lock()
		delete(c.history.totals, r.ID)
		c.history.Unlock()
	}
	return result, nil
}
func (c *console) dropDevice(id string) {
	for conn, key := range c.clients.connected {
		if key == id {
			conn.SetDeadline(time.Now())
			go conn.Close()
		}
	}
	delete(c.clients.seen, id)
}

func (c *console) clientList() ([]clientInfo, map[string]string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	devices := map[string]string{}
	for _, e := range c.devices {
		if len(e.Grants) == 0 {
			devices[e.Device] = e.PublicTCP
		}
	}
	rows := []clientInfo{}
	b := c.clients
	if b == nil {
		return rows, devices
	}
	c.history.Lock()
	defer c.history.Unlock()
	now := time.Now()
	for id, r := range b.records {
		if r.Removed {
			continue
		}
		d := clientInfo{registration: r, deviceTotals: c.history.totals[id], presence: b.seen[id], Paired: len(r.Certificate) > 0}
		if d.ClientQueue != nil && d.queueRevision != c.cfg.Revision() {
			d.ClientQueue = nil
		}
		d.Certificate = nil
		d.Revision = ""
		if cert, err := x509.ParseCertificate(r.Certificate); err == nil {
			d.ValidTo = cert.NotAfter.UnixMilli()
		}
		if v := b.invites[id]; now.Before(v.until) {
			d.Expires = v.until.UnixMilli()
		}
		for _, e := range c.history.active {
			if e.Source == id {
				d.Active++
				d.Total++
				d.Up += e.Up
				d.Down += e.Down
			}
		}
		d.Online = !r.Blocked && d.Paired && (d.Active > 0 || d.Last >= now.Add(-30*time.Second).UnixMilli() && d.Last >= c.since)
		if !d.Online || now.UnixMilli()-d.LastTun > 30000 {
			d.Mode = ""
		}
		rows = append(rows, d)
	}
	slices.SortFunc(rows, func(a, b clientInfo) int { return strings.Compare(a.Label, b.Label) })
	return rows, devices
}

func (c *console) checkpoint() {
	h := &c.history
	h.Lock()
	snapshot := maps.Clone(h.totals)
	for _, e := range h.active {
		if t, ok := snapshot[e.Source]; ok {
			t.Total++
			t.Up += e.Up
			t.Down += e.Down
			snapshot[e.Source] = t
		}
	}
	data, err := json.Marshal(snapshot)
	h.Unlock()
	if err == nil {
		err = writeAtomic(c.clients.path+".stats", data)
	}
	if err != nil {
		log.Printf("сохранение статистики клиентов: %v", err)
	}
}
func (c *console) startStats(ctx context.Context) func() {
	h := &c.history
	h.totals = map[string]deviceTotals{}
	if data, err := os.ReadFile(c.clients.path + ".stats"); err == nil {
		if json.Unmarshal(data, &h.totals) != nil || h.totals == nil {
			log.Print("не удалось прочитать статистику клиентов")
			h.totals = map[string]deviceTotals{}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.checkpoint()
			}
		}
	}()
	return func() { <-done; c.checkpoint() }
}

// A pairing handshake proves possession of the proposed client key. This
// separate SNI has no access to CONNECT, session data or the admin API.
func (c *console) clientTLS(base *tls.Config, listen string) *tls.Config {
	cfg := base.Clone()
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		c.mu.RLock()
		defer c.mu.RUnlock()
		b := c.clients
		t := base.Clone()
		outside := false
		if h.Conn != nil {
			ip, _, _ := net.SplitHostPort(h.Conn.RemoteAddr().String())
			outside = !sourceAllowed("", ip)
			if outside && !externalSource(ip) {
				return nil, errors.New("недопустимый адрес клиента")
			}
		}
		if h.ServerName == device.PairName {
			for id, inv := range b.invites {
				r := b.records[id]
				if h.Conn != nil {
					ip, _, _ := net.SplitHostPort(h.Conn.RemoteAddr().String())
					if !r.canPair(ip) {
						continue
					}
				}
				if r.Listen == listen && !r.Blocked && !r.Removed && time.Now().Before(inv.until) {
					t.ClientAuth = tls.RequireAnyClientCert
					t.ClientCAs = nil
					t.VerifyConnection = func(s tls.ConnectionState) error {
						if len(s.PeerCertificates) != 1 {
							return errors.New("ожидается сертификат устройства")
						}
						leaf := s.PeerCertificates[0]
						if leaf.IsCA || len(leaf.Raw) > 4096 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
							return errors.New("неверный сертификат")
						}
						roots := x509.NewCertPool()
						roots.AddCert(leaf)
						_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
						return err
					}
					return t, nil
				}
			}
			return nil, errors.New("нет действующего приглашения")
		}
		t.ClientCAs = x509.NewCertPool()
		// The handler additionally matches the exact leaf on every request.
		t.VerifyConnection = nil
		for _, r := range b.records {
			if ((outside && r.External) || (!outside && !r.ExternalOnly)) && r.Listen == listen && !r.Blocked && !r.Removed && len(r.Certificate) > 0 {
				cert, err := x509.ParseCertificate(r.Certificate)
				if err != nil {
					return nil, err
				}
				t.ClientCAs.AddCert(cert)
			}
		}
		return t, nil
	}
	return cfg
}

func sourceAllowed(lock, ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Is4() && a.IsPrivate() && (lock == "" || lock == ip)
}
func (c *console) pairClient(w http.ResponseWriter, req *http.Request, listen, ip string) {
	if req.Method != "POST" || req.RequestURI != "/v1/pair" || req.ContentLength != 32 || len(req.TLS.PeerCertificates) != 1 {
		http.Error(w, "отказ", 403)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 33))
	if err != nil || len(raw) != 32 {
		http.Error(w, "отказ", 403)
		return
	}
	digest := sha256.Sum256(raw)
	der := req.TLS.PeerCertificates[0].Raw
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.clients
	for _, prev := range b.records {
		if bytes.Equal(prev.Certificate, der) {
			http.Error(w, "ключ уже зарегистрирован", 409)
			return
		}
	}
	for id, invite := range b.invites {
		r := b.records[id]
		if invite.hash != digest || !time.Now().Before(invite.until) || r.Listen != listen || r.Blocked || r.Removed || !r.canPair(ip) {
			continue
		}
		next := maps.Clone(b.records)
		r.Certificate = der
		r.Revision = fmt.Sprintf("%x", sha256.Sum256(der))
		r.Serial++
		next[id] = r
		if err := c.saveClients(next); err != nil {
			log.Printf("регистрация %s: %v", id, err)
			http.Error(w, "проверьте настройки устройства", 409)
			return
		}
		delete(b.invites, id)
		c.dropDevice(id)
		c.advertise(w, r)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Error(w, "отказ", 403)
}

type incomingConn struct{}

func (c *console) clientHandler(listen string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ip, _, _ := net.SplitHostPort(req.RemoteAddr)
		if req.TLS == nil || len(req.TLS.PeerCertificates) != 1 || (!sourceAllowed("", ip) && !externalSource(ip)) {
			http.Error(w, "отказ", 403)
			return
		}
		if req.TLS.ServerName == device.PairName {
			c.pairClient(w, req, listen, ip)
			return
		}
		if len(req.TLS.VerifiedChains) == 0 {
			http.Error(w, "отказ", 403)
			return
		}
		conn, _ := req.Context().Value(incomingConn{}).(net.Conn)
		if conn == nil {
			http.Error(w, "отказ", 403)
			return
		}
		c.mu.Lock()
		b := c.clients
		for id, r := range b.records {
			if r.Listen != listen || r.Blocked || r.Removed || !r.accepts(ip) || !bytes.Equal(r.Certificate, req.TLS.PeerCertificates[0].Raw) {
				continue
			}
			if externalSource(ip) && strings.HasPrefix(req.RequestURI, "/v1/panel/") && !r.ExternalPanel {
				c.mu.Unlock()
				http.Error(w, "Веб-панель доступна только в локальной сети", http.StatusForbidden)
				return
			}
			if b.slots[id] == nil {
				b.slots[id] = make(chan struct{}, 128)
			}
			if req.RequestURI == "/v1/session" {
				c.advertise(w, r)
			}
			g := gateway{server{c}, r.profile(), b.slots[id]}
			authenticated(conn)
			b.connected[conn] = id
			now := time.Now().UnixMilli()
			p := b.seen[id]
			if label, ok := strings.CutPrefix(req.UserAgent(), "MultiPassport/"); ok {
				version, mode, _ := strings.Cut(label, " ")
				if len(version) <= 24 && device.AppName.MatchString(version) {
					p.Version = version
				}
				if mode == "full" || mode == "scoped" {
					p.Mode = mode
					p.LastTun = now
				}
			}
			b.seen[id] = p
			c.history.Lock()
			t := c.history.totals[id]
			firstRemote := externalSource(ip) && (t.IP != ip || now-t.Last > 30000 || t.Last < c.since)
			t.IP = ip
			t.Last = now
			c.history.totals[id] = t
			c.history.Unlock()
			c.mu.Unlock()
			if firstRemote {
				log.Printf("Внешнее подключение · %s · %s", id, ip)
			}
			defer func() { c.mu.Lock(); delete(b.connected, conn); c.mu.Unlock() }()
			if req.RequestURI == "/v1/traffic" {
				c.streamTraffic(w, req, r, &g)
				return
			}
			if req.RequestURI == "/v1/local-flows" {
				c.localFlows(w, req, r)
				return
			}
			if req.RequestURI == "/v1/runtime" {
				c.runtime(w, req, r)
				return
			}
			if strings.HasPrefix(req.RequestURI, "/v1/panel/") {
				c.devicePanel(w, req, r)
				return
			}
			g.ServeHTTP(w, req)
			return
		}
		c.mu.Unlock()
		http.Error(w, "отказ", 403)
	})
}
