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
	DNSBlock     string             `json:"dnsBlock,omitempty"`
	CanPrepare   bool               `json:"canPrepare,omitempty"`
	Automatic    bool               `json:"automatic"`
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
	DirectDevice string   `json:"directDevice,omitempty"`
	Prepared     bool     `json:"prepared,omitempty"`
	Protocol     string   `json:"protocol,omitempty"`
	Port         int      `json:"port,omitempty"`
	Kind         string   `json:"kind"`
	Device       string   `json:"device"`
	Addresses    []string `json:"addresses"`
	Waiting      string   `json:"waiting"`
}
type networkClient struct {
	known    exits.GatewayMemory // immutable snapshots, guarded by mu
	changes  chan time.Time      // initialized before serving requests
	pending  *routeTrial         // protected by console.mu, serializes profile and VPN changes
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

// An automatic selector can be ambiguous while all established service
// sockets are bound to the configured physical interface. Expose the proof
// separately. Never turn it into an installed rule or a remembered gateway.
func (status networkStatus) withDirectPaths(cfg exits.Config, states []exits.State) networkStatus {
	routes := cfg.ActiveRoutes()
	if !status.Available || status.Failure != "" || status.Confirmation != nil || len(routes) != len(status.Rows) {
		return status
	}
	status.Rows = slices.Clone(status.Rows)
	for i, r := range routes {
		row := &status.Rows[i]
		e := cfg.Exits[r.Exit]
		if !r.Auto || r.Kind != "gateway" || !e.SystemTransport() || cfg.Exits[e.Transport].Type != "physical" ||
			row.Kind != "gateway" || row.Prepared || row.Waiting != "Шлюз VPN не определён" || len(row.Addresses) != 0 || row.Port != 0 || row.Device != "" {
			continue
		}
		for _, s := range states {
			if s.ID != r.Exit || s.Error != "" || len(s.Devices) != 1 || s.LinkIndex <= 0 || s.ParentDevice == "" {
				continue
			}
			if o := s.Observed; o != nil && (o.Mismatch || o.Parent != s.ParentDevice || o.Device != s.Devices[0]) {
				continue
			}
			row.DirectDevice = s.ParentDevice
		}
	}
	return status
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
	readOnly := q.Action == "status" || q.Action == "dnsStatus"
	if readOnly {
		timeout = 2 * time.Second
	}
	conn.SetDeadline(time.Now().Add(timeout))
	var body any = q
	if readOnly {
		body = map[string]string{"action": q.Action}
	}
	if json.NewEncoder(conn).Encode(body) != nil || json.NewDecoder(io.LimitReader(conn, 32768)).Decode(&s) != nil {
		return s, errors.New("нет ответа помощника системных маршрутов")
	}
	if s.Failure != "" {
		return s, errors.New(s.Failure)
	}
	if !readOnly && (!revisionPattern.MatchString(s.Reviewed) || len(s.Rows) != len(q.Targets)) {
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
	c.network.mu.Lock()
	known := c.network.known
	c.network.mu.Unlock()
	var approved exits.ApprovedGateway
	b := managedRegistration(cfg)
	if st := b.send(ctx, "status"); st != nil && st.Wanted && (st.Phase == "preparing" || st.Phase == "auth" || st.Phase == "recovering" || st.Phase == "connected") {
		approved = exits.ApprovedGateway{ID: b.ID, Unit: b.Unit, Address: b.Address, Port: b.Port}
	}
	targets, err := cfg.SystemTargetsForLaunch(ctx, known, approved)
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
	if len(cfg.SystemRoutes) > 0 {
		cfg.FirstRun = false
	}
	if err = cfg.ValidateSystemRoutes(); err != nil {
		return empty, err
	}
	for _, r := range cfg.ActiveRoutes() {
		if r.Kind == "gateway" && cfg.Exits[r.Via].Type == "vpn" && !slices.Contains(c.cfg.SystemRoutes, r) {
			return empty, errors.New("для шлюза выберите физическую сеть. Резерв настраивается в интерфейсах")
		}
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
		c.network.wake()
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
	setupDigest  string
	setup, ready bool
	info         routeConfirmation
	timer        *time.Timer
	cfg          exits.Config
	orig, data   []byte
	lock         *os.File
	result       networkStatus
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
	if p.setup && q.Action == "confirm" && !p.ready {
		return networkStatus{}, errors.New("проверка ещё не завершена")
	}
	p.timer.Stop()
	c.network.pending = nil
	defer c.network.wake()
	defer p.lock.Close()
	var err error
	if q.Action == "confirm" {
		var current []byte
		current, err = os.ReadFile(c.path)
		if err == nil && (!bytes.Equal(p.orig, current) || time.Now().UnixMilli() >= p.info.Until) {
			err = errors.New("истекло время проверки или изменился профиль")
		}
		if err == nil && p.setup {
			err = validateDevices(p.cfg, c.devices)
			if err == nil && p.setupDigest != "" {
				var checked networkStatus
				checked, err = c.networkSync(context.Background(), p.cfg, true, "")
				if err == nil && (checked.Reviewed != p.setupDigest || time.Now().UnixMilli() >= p.info.Until) {
					err = errors.New("сеть изменилась. Повторите проверку маршрутов")
				}
			}
		}
		if err == nil && p.setup {
			err = writeAtomic(c.path+".bak", p.orig)
		}
		if err == nil {
			err = writeAtomic(c.path, p.data)
		}
		if err == nil {
			c.cfg = p.cfg
			return p.result, nil
		}
	}
	if p.setup && len(p.cfg.SystemRoutes) == 0 {
		return networkStatus{}, err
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
	changes := c.network.changes
	go watchNetwork(ctx, changes)
	scheduleNetwork(ctx, changes, func(trigger time.Time) bool {
		return c.reconcileNetwork(ctx, trigger)
	})
}

func (c *console) reconcileNetwork(ctx context.Context, trigger time.Time) bool {
	c.mu.RLock()
	cfg := c.cfg
	trial := c.trial != nil
	if trial {
		cfg = *c.trial
	}
	pending := c.network.pending != nil
	c.mu.RUnlock()
	if pending {
		return false
	}
	var status networkStatus
	var targets []exits.SystemTarget
	var err error
	waiting := false
	if len(cfg.SystemRoutes) > 0 {
		// Resolve outside the forwarding lock. Never overwrite a temporary trial.
		targets, err = c.networkTargets(ctx, cfg)
		c.mu.RLock()
		current := c.cfg
		if c.trial != nil {
			current = *c.trial
		}
		if c.network.pending != nil || trial != (c.trial != nil) || current.Revision() != cfg.Revision() || ctx.Err() != nil {
			c.mu.RUnlock()
			return true
		}
		if err == nil {
			status, err = c.network.send(ctx, networkCommand{Action: "apply", Targets: targets})
		}
		c.network.mu.Lock()
		c.network.last = ""
		if err == nil {
			c.network.verified = make(map[exits.SystemRoute]exits.SystemTarget)
			active := cfg.ActiveRoutes()
			for i, t := range targets {
				if !active[i].Auto && t.Kind == "gateway" && len(t.Addresses) > 0 {
					c.network.verified[active[i]] = t
				}
			}
		} else {
			c.network.last = err.Error()
			waiting = true
		}
		c.network.mu.Unlock()
		c.mu.RUnlock()
	}
	if trial || ctx.Err() != nil {
		return waiting
	}
	c.recovery.system(cfg.ActiveRoutes(), status, err)
	hasVPN := false
	for _, e := range cfg.Exits {
		if e.Type == "vpn" {
			hasVPN = true
			break
		}
	}
	if !hasVPN {
		c.network.mu.Lock()
		c.network.known = nil
		c.network.mu.Unlock()
		c.recovery.observe(ctx, nil, trigger, c.probe)
		return waiting
	}
	scan, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	states, lookupErr := cfg.Inventory(scan)
	if lookupErr != nil || scan.Err() != nil {
		return true
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.trial != nil || c.network.pending != nil || c.cfg.Revision() != cfg.Revision() {
		return true
	}
	if err == nil {
		c.network.recordGateways(cfg, targets, status, states)
	}
	return c.recovery.observe(ctx, routeSamples(cfg, states, status, err), trigger, c.probe) || waiting
}

// Adopt only new direct service bindings. Unrelated saves must never turn an
// existing installation into automatic mode or resurrect a deleted rule.
func updateAutomaticRoutes(cfg *exits.Config, before exits.Config, available func() bool) {
	eligible := func(id string) bool {
		e := cfg.Exits[id]
		return e.SystemTransport() && e.Service != "" && cfg.Exits[e.Transport].Type == "physical"
	}
	cfg.SystemRoutes = slices.DeleteFunc(cfg.SystemRoutes, func(r exits.SystemRoute) bool { return r.Auto && !eligible(r.Exit) })
	var add []string
	for id := range cfg.Exits {
		if !eligible(id) || before.Exits[id].Transport != "" {
			continue
		}
		if !slices.ContainsFunc(cfg.SystemRoutes, func(r exits.SystemRoute) bool { return r.Kind == "gateway" && r.Exit == id }) {
			add = append(add, id)
		}
	}
	if len(add) == 0 || !available() {
		return
	}
	slices.Sort(add)
	for _, id := range add {
		cfg.SystemRoutes = append(cfg.SystemRoutes, exits.SystemRoute{Kind: "gateway", Exit: id, Auto: true})
	}
}

func (n *networkClient) recordGateways(cfg exits.Config, targets []exits.SystemTarget, status networkStatus, states []exits.State) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !status.CanPrepare || len(status.Rows) != len(targets) {
		n.known = nil
		return
	}
	confirmed := slices.Clone(targets)
	for i, t := range targets {
		row := status.Rows[i]
		if row.Waiting != "" || row.Kind != t.Kind || row.Device != t.Device || row.Prepared != t.Prepared || row.Protocol != t.Protocol || row.Port != t.Port || !slices.Equal(row.Addresses, t.Addresses) {
			confirmed[i] = exits.SystemTarget{}
		}
	}
	n.known = cfg.ConfirmGateways(n.known, confirmed, states, time.Now())
}
