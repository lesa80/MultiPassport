package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"multipassport.local/v2/internal/exits"
)

type dnsIdentity struct {
	Device    string   `json:"device"`
	Source    string   `json:"source"`
	Gateway   string   `json:"gateway"`
	MAC       string   `json:"mac"`
	Resolvers []string `json:"resolvers"`
}

type dnsBinding struct {
	Locked bool         `json:"locked"`
	Pin    *dnsIdentity `json:"pin"`
}

type dnsRequest struct {
	Action   string `json:"action"`
	Revision string `json:"revision"`
	Reviewed string `json:"reviewed,omitempty"`
	Apply    bool   `json:"apply"`
}

type networkStatus struct {
	Confirmation *routeConfirmation `json:"confirmation,omitempty"`
	Guarded      bool               `json:"guarded,omitempty"`
	Binding      *dnsBinding        `json:"binding,omitempty"`
	Available    bool               `json:"available"`
	Rows         []networkRow       `json:"rows"`
	Failure      string             `json:"failure,omitempty"`
	Reviewed     string             `json:"reviewed,omitempty"`
	Legacy       map[string]string  `json:"legacy,omitempty"`
}
type networkRow struct {
	Kind      string   `json:"kind"`
	Device    string   `json:"device"`
	Addresses []string `json:"addresses"`
	Waiting   string   `json:"waiting"`
}
type networkClient struct {
	pending  *routeTrial // protected by console.mu, serializes profile and VPN changes
	path     string
	mu       sync.Mutex
	last     string
	verified map[exits.SystemRoute]exits.SystemTarget
}
type networkCommand struct {
	BindDNS  string               `json:"bindDNS,omitempty"`
	Action   string               `json:"action"`
	Targets  []exits.SystemTarget `json:"targets"`
	Reviewed string               `json:"reviewed,omitempty"`
}

func (n *networkClient) send(ctx context.Context, q networkCommand) (networkStatus, error) {
	var s networkStatus
	path := n.path
	if path == "" {
		path = fmt.Sprintf("/run/multipassport-network-%d.sock", os.Getuid())
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return s, errors.New("помощник системных маршрутов недоступен")
	}
	defer conn.Close()
	timeout := 10 * time.Second
	if q.Action == "status" {
		timeout = 2 * time.Second
	}
	conn.SetDeadline(time.Now().Add(timeout))
	var body any = q
	if q.Action == "status" {
		body = map[string]string{"action": "status"}
	}
	if json.NewEncoder(conn).Encode(body) != nil || json.NewDecoder(io.LimitReader(conn, 32768)).Decode(&s) != nil {
		return s, errors.New("нет ответа помощника системных маршрутов")
	}
	if s.Failure != "" {
		return s, errors.New(s.Failure)
	}
	if q.Action != "status" && (!revisionPattern.MatchString(s.Reviewed) || len(s.Rows) != len(q.Targets)) {
		return s, errors.New("неверный ответ сетевой службы")
	}
	s.Available = true
	return s, nil
}

func existsUnit(name string) bool {
	for _, root := range []string{"/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/"} {
		if _, err := os.Stat(root + name); err == nil {
			return true
		}
	}
	return false
}

func (c *console) networkState(ctx context.Context) networkStatus {
	s, err := c.network.send(ctx, networkCommand{Action: "status"})
	if err != nil {
		s.Failure = err.Error()
	} else {
		c.network.mu.Lock()
		s.Failure = c.network.last
		c.network.mu.Unlock()
	}
	c.mu.RLock()
	cfg := c.cfg
	if trial := c.network.pending; trial != nil {
		s.Confirmation = &trial.info
		s.Rows = nil // temporary helper slots do not match the persisted list
	}
	c.mu.RUnlock()
	s.Legacy = map[string]string{}
	if c.peerID != "" {
		s.Legacy[c.peerID] = cfg.Exits[c.peerID].Peer
	}
	if existsUnit("multipassport-gateway.service") {
		for id, e := range cfg.Exits {
			if e.GatewayHost != "" {
				s.Legacy[id] = e.GatewayHost
			}
		}
	}
	if existsUnit("multipassport-wifi-dns.timer") {
		s.Legacy["#dns"] = "DNS Wi-Fi"
	}
	return s
}

func (c *console) networkTargets(ctx context.Context, cfg exits.Config) ([]exits.SystemTarget, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cfg.SystemRoutes = cfg.ActiveRoutes()
	for _, r := range cfg.SystemRoutes {
		switch r.Kind {
		case "gateway":
			if r.Exit == c.peerID || (cfg.Exits[r.Exit].GatewayHost != "" && existsUnit("multipassport-gateway.service")) {
				return nil, fmt.Errorf("шлюз %s уже обслуживает отдельная служба", r.Exit)
			}
			for id, e := range cfg.Exits {
				if (id == c.peerID && e.Peer != "" && (r.Host == e.Peer || cfg.Exits[r.Exit].Peer == e.Peer)) ||
					(e.GatewayHost != "" && strings.EqualFold(e.GatewayHost, r.Host) && existsUnit("multipassport-gateway.service")) {
					return nil, errors.New("адрес уже занят отдельной службой")
				}
			}
		case "dns":
			if cfg.Exits[r.Exit].Type == "physical" && existsUnit("multipassport-wifi-dns.timer") {
				return nil, errors.New("DNS физической сети уже обслуживает отдельная служба")
			}
		case "return":
			if r.Protocol == "tcp" {
				ssh := c.sshStatus(ctx)
				if ssh.Enabled && ssh.Port == r.Port {
					return nil, errors.New("порт уже обслуживает помощник SSH")
				}
			}
		}
	}
	targets, err := cfg.SystemTargets(ctx)
	if err == nil {
		c.network.mu.Lock()
		defer c.network.mu.Unlock()
		for i, t := range targets {
			if t.Kind == "gateway" && t.PendingDNS && t.LinkKey != "" {
				if prev, ok := c.network.verified[cfg.SystemRoutes[i]]; ok && prev.LinkKey == t.LinkKey {
					targets[i] = prev
				}
			}
		}
	}
	return targets, err
}

func (c *console) networkSync(ctx context.Context, cfg exits.Config, preview bool, reviewed string) (networkStatus, error) {
	targets, err := c.networkTargets(ctx, cfg)
	if err != nil {
		return networkStatus{}, err
	}
	q := networkCommand{Action: "apply", Targets: targets, Reviewed: reviewed}
	if preview {
		q.Action = "preview"
	}
	return c.network.send(ctx, q)
}

// Bind approval both to the exact profile and to the helper's resolved kernel plan.
func networkReview(cfg exits.Config, digest string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(cfg.Revision()+digest)))
}

// Binding is a machine-local constraint, independent of the portable profile.
// Only intent crosses the API. The helper discovers the network both times.
func (c *console) changeBinding(ctx context.Context, req dnsRequest) (networkStatus, error) {
	var empty networkStatus
	if req.Action != "capture" && req.Action != "clear" {
		return empty, errors.New("неизвестное действие привязки DNS")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg := c.cfg
	if cfg.Revision() != req.Revision || c.trial != nil || c.network.pending != nil {
		return empty, errors.New("профиль изменился или идёт проверка VPN. Обновите страницу")
	}
	if existsUnit("multipassport-wifi-dns.timer") {
		return empty, errors.New("DNS физической сети обслуживает отдельная служба")
	}
	targets, err := c.networkTargets(ctx, cfg)
	if err != nil {
		return empty, err
	}
	q := networkCommand{Action: "preview", Targets: targets, BindDNS: req.Action}
	plan, err := c.network.send(ctx, q)
	if err != nil {
		return empty, err
	}
	if plan.Binding == nil || plan.Binding.Locked || (plan.Binding.Pin != nil) != (req.Action == "capture") {
		return empty, errors.New("помощник не подтвердил привязку DNS")
	}
	digest := plan.Reviewed
	plan.Reviewed = networkReview(cfg, req.Action+digest)
	if !req.Apply {
		return plan, nil
	}
	if plan.Reviewed != req.Reviewed {
		return empty, errors.New("сеть или привязка изменилась. Повторите проверку")
	}
	q.Action, q.Reviewed = "apply", digest
	return c.network.send(ctx, q)
}

func (c *console) changeNetwork(ctx context.Context, ch changes) (networkStatus, error) {
	var empty networkStatus
	if ch.SystemRoutes == nil || ch.Routing != nil || ch.Groups != nil || ch.Timeout != 0 || ch.Health != nil || ch.Rules != nil || ch.Probes != nil || ch.Transports != nil || ch.ExitEdits != nil || ch.SSHReturn != nil || ch.Release != nil || ch.ServerInfo != nil || ch.DiscoverExits {
		return empty, errors.New("измените системные маршруты отдельно")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	orig, err := os.ReadFile(c.path)
	if err != nil {
		return empty, err
	}
	cfg, err := exits.Load(bytes.NewReader(orig))
	if err != nil || c.trial != nil || c.network.pending != nil || cfg.Revision() != ch.Revision || cfg.Revision() != c.cfg.Revision() {
		return empty, errors.New("профиль изменился или идёт проверка VPN. Обновите страницу")
	}
	cfg.SystemRoutes = slices.Clone(*ch.SystemRoutes)
	if err = cfg.ValidateSystemRoutes(); err != nil {
		return empty, err
	}
	if err = checkPair(cfg, c.peerID); err != nil {
		return empty, err
	}
	// A binding change may only accompany a physical DNS rule. The legacy
	// helper persists the pin OR the reply policy, never both in one command.
	guarded := false
	for _, r := range c.cfg.ActiveRoutes() {
		if r.Kind == "return" && r.Protocol == "tcp" && !slices.Contains(cfg.ActiveRoutes(), r) {
			guarded = true
		}
	}
	if ch.BindDNS != "" {
		physical := func(r exits.SystemRoute) bool { return r.Kind == "dns" && cfg.Exits[r.Exit].Type == "physical" }
		rest := func(v exits.Config) []exits.SystemRoute {
			return slices.DeleteFunc(slices.Clone(v.SystemRoutes), func(r exits.SystemRoute) bool { return r.Kind == "dns" })
		}
		if (ch.BindDNS != "capture" && ch.BindDNS != "clear") || !slices.ContainsFunc(cfg.ActiveRoutes(), physical) ||
			!slices.Equal(rest(cfg), rest(c.cfg)) || existsUnit("multipassport-wifi-dns.timer") {
			return empty, errors.New("измените привязку только вместе с DNS физической сети")
		}
	}
	targets, err := c.networkTargets(ctx, cfg)
	if err != nil {
		return empty, err
	}
	q := networkCommand{Action: "preview", Targets: targets, BindDNS: ch.BindDNS}
	s, err := c.network.send(ctx, q)
	if err != nil {
		return empty, err
	}
	if ch.BindDNS != "" && (s.Binding == nil || s.Binding.Locked || (s.Binding.Pin != nil) != (ch.BindDNS == "capture")) {
		return empty, errors.New("помощник не подтвердил ограничение DNS")
	}
	q.Reviewed = s.Reviewed
	s.Guarded = guarded
	s.Reviewed = networkReview(cfg, ch.BindDNS+q.Reviewed)
	if !ch.Apply {
		return s, nil
	}
	if s.Reviewed != ch.Reviewed {
		return empty, errors.New("настройки или сеть изменились. Повторите проверку")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return empty, err
	}
	data = append(data, '\n')
	if err = writeAtomic(c.path+".bak", orig); err != nil {
		return empty, err
	}
	var lock *os.File
	if guarded {
		if lock, err = vpnLock(); err != nil {
			return empty, err
		}
	}
	// Stage changes to the profile before asking the helper to change its
	// machine-local pin. A rejected plan restores the original bytes.
	writeFirst := ch.BindDNS != "" && cfg.Revision() != c.cfg.Revision()
	if writeFirst {
		if err = writeAtomic(c.path, data); err != nil {
			return empty, err
		}
	}
	q.Action = "apply"
	result, err := c.network.send(ctx, q)
	if err == nil && !guarded && ch.BindDNS == "" && cfg.Revision() != c.cfg.Revision() {
		err = writeAtomic(c.path, data)
	}
	if err != nil {
		if lock != nil {
			lock.Close()
		}
		if writeFirst {
			err = errors.Join(err, writeAtomic(c.path, orig))
		}
		_, rollback := c.networkSync(context.Background(), c.cfg, false, "")
		return empty, errors.Join(err, rollback)
	}
	if guarded {
		// The 60s deadline is shorter than the helper lease (90s). No
		// client heartbeat can commit a temporary change on the user's behalf.
		var id [16]byte
		rand.Read(id[:])
		p := &routeTrial{info: routeConfirmation{ID: fmt.Sprintf("%x", id), Until: time.Now().Add(time.Minute).UnixMilli()}, cfg: cfg, orig: orig, data: data, lock: lock, result: result}
		c.network.pending = p
		p.timer = time.AfterFunc(time.Minute, func() { c.finishRoutes(routeDecision{ID: p.info.ID, Action: "rollback"}) })
		result.Confirmation = &p.info
	} else {
		c.cfg = cfg
	}
	c.network.mu.Lock()
	c.network.last = ""
	c.network.mu.Unlock()
	return result, nil
}

type routeConfirmation struct {
	ID    string `json:"id"`
	Until int64  `json:"until"`
}
type routeTrial struct {
	info       routeConfirmation
	timer      *time.Timer
	cfg        exits.Config
	orig, data []byte
	lock       *os.File
	result     networkStatus
}
type routeDecision struct {
	ID     string `json:"id"`
	Action string `json:"action"`
}

func (c *console) finishRoutes(q routeDecision) (networkStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.network.pending
	if p == nil || q.ID != p.info.ID || (q.Action != "confirm" && q.Action != "rollback") {
		return networkStatus{}, errors.New("временная проверка завершена. Обновите состояние маршрутов")
	}
	p.timer.Stop()
	c.network.pending = nil
	defer p.lock.Close()
	var err error
	if q.Action == "confirm" {
		var current []byte
		current, err = os.ReadFile(c.path)
		if err == nil && (!bytes.Equal(p.orig, current) || time.Now().UnixMilli() >= p.info.Until) {
			err = errors.New("истекло время проверки или изменился профиль")
		}
		if err == nil {
			err = writeAtomic(c.path, p.data)
		}
		if err == nil {
			c.cfg = p.cfg
			return p.result, nil
		}
	}
	result, back := c.networkSync(context.Background(), c.cfg, false, "")
	if back != nil {
		c.network.mu.Lock()
		c.network.last = "Не удалось восстановить маршрут: " + back.Error()
		c.network.mu.Unlock()
	}
	return result, errors.Join(err, back)
}

func networkPeer(cfg exits.Config, id string) bool {
	return cfg.Exits[id].Peer != "" && slices.ContainsFunc(cfg.ActiveRoutes(), func(r exits.SystemRoute) bool { return r.Kind == "gateway" && r.Exit == id })
}

func (c *console) maintainNetwork(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		c.mu.RLock()
		cfg := c.cfg
		if c.trial != nil {
			cfg = *c.trial
		}
		c.mu.RUnlock()
		if len(cfg.SystemRoutes) > 0 {
			// Resolve without holding the forwarding path's lock. Serialize the
			// actual lease update with writes and discard stale snapshots.
			targets, err := c.networkTargets(ctx, cfg)
			c.mu.RLock()
			current := c.cfg
			if c.trial != nil {
				current = *c.trial
			}
			if c.network.pending == nil && current.Revision() == cfg.Revision() && ctx.Err() == nil {
				if err == nil {
					_, err = c.network.send(ctx, networkCommand{Action: "apply", Targets: targets})
				}
				c.network.mu.Lock()
				c.network.last = ""
				if err == nil {
					c.network.verified = make(map[exits.SystemRoute]exits.SystemTarget)
					active := cfg.ActiveRoutes()
					for i, t := range targets {
						if t.Kind == "gateway" && len(t.Addresses) > 0 {
							c.network.verified[active[i]] = t
						}
					}
				}
				if err != nil {
					c.network.last = err.Error()
				}
				c.network.mu.Unlock()
			}
			c.mu.RUnlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
