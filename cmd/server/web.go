package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"multipassport.local/v2/internal/control"
	"multipassport.local/v2/internal/diagnostic"
	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/peerroute"
	"multipassport.local/v2/internal/vpn"
)

//go:embed static
var assets embed.FS

type console struct {
	network     networkClient
	recovery    recoveryMonitor
	sshSocket   string
	clients     *registry
	sites       siteChecks
	desktop     desktopMonitor
	health      healthMonitor
	queueHealth exits.QueueHealth
	trial       *exits.Config
	peerID      string
	route       interface {
		Sync(exits.Config, bool) peerroute.Result
		Status() peerroute.Result
	}
	devices             []enrollment
	mu                  sync.RWMutex
	cfg                 exits.Config
	path, hostname, key string
	since               int64
	history             history
	guard               *pathGuard
	slots               chan struct{}
}

func newConsole(cfg exits.Config, path string, guard *pathGuard) (*console, error) {
	host, _ := os.Hostname()
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	c := &console{network: networkClient{changes: make(chan time.Time, 1)}, cfg: cfg, path: path, hostname: host, since: time.Now().UnixMilli(), key: hex.EncodeToString(token), guard: guard, slots: make(chan struct{}, 6)}
	err := os.WriteFile(filepath.Join(filepath.Dir(control.Socket()), "web.key"), []byte(c.key+"\n"), 0600)
	return c, err
}
func (c *console) config() exits.Config { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

type changes struct {
	BindDNS       string                        `json:"bindDNS,omitempty"`
	SystemRoutes  *[]exits.SystemRoute          `json:"systemRoutes,omitempty"`
	Release       *releaseRequest               `json:"release,omitempty"`
	DiscoverExits bool                          `json:"discoverExits,omitempty"`
	ExitEdits     map[string]exitEdit           `json:"exitEdits,omitempty"`
	ServerInfo    *serverInfo                   `json:"serverInfo,omitempty"`
	SSHReturn     *sshReturnCommand             `json:"sshReturn,omitempty"`
	Health        map[string]exits.HealthPolicy `json:"health,omitempty"`
	Routing       *exits.Routing                `json:"routing,omitempty"`
	Transports    map[string]transportEdit      `json:"transports,omitempty"`
	Reviewed      string                        `json:"reviewed,omitempty"`
	Revision      string                        `json:"revision"`
	Rules         []exits.Rule                  `json:"rules"`
	Groups        map[string][]string           `json:"groups"`
	Timeout       int                           `json:"timeoutSeconds"`
	Probes        map[string]string             `json:"probes"`
	Apply         bool                          `json:"apply"`
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".console-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}
func (c *console) change(ch changes) (string, error) {
	cfg, err := c.configure(ch)
	if err != nil {
		return "", err
	}
	return cfg.Revision(), nil
}
func (c *console) configure(ch changes) (exits.Config, error) {
	return c.configureDraft(&ch)
}
func (c *console) configureDraft(ch *changes) (exits.Config, error) {
	if ch.Apply && (ch.Health != nil || len(ch.Transports) > 0 || ch.Routing != nil) {
		lock, err := vpnLock()
		if err != nil {
			return exits.Config{}, err
		}
		defer lock.Close()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.network.pending != nil {
		return exits.Config{}, errors.New("сначала подтвердите доступ в системных маршрутах")
	}
	orig, err := os.ReadFile(c.path)
	if err != nil {
		return exits.Config{}, err
	}
	cfg, err := exits.Load(bytes.NewReader(orig))
	if err != nil || cfg.Revision() != c.cfg.Revision() || ch.Revision != c.cfg.Revision() {
		return exits.Config{}, errors.New("Профиль изменился. Обновите страницу перед сохранением.")
	}
	if ch.Groups["default"] == nil {
		return exits.Config{}, errors.New("Нужно базовое подключение с идентификатором default")
	}
	if cfg.Routing != nil && ch.Routing == nil {
		return exits.Config{}, errors.New("обновите панель для работы с подключениями")
	}
	if err := c.editExits(cfg, ch); err != nil {
		return exits.Config{}, err
	}
	if ch.Routing != nil {
		if len(ch.Transports) > 0 {
			return exits.Config{}, errors.New("выберите транспорт в подключении")
		}
		cfg.Routing = ch.Routing
		cfg.Groups = ch.Groups
		cfg.Rules = ch.Rules
		cfg.ApplyRuleGroups()
		plan, err := cfg.Plan()
		if err != nil {
			return exits.Config{}, err
		}
		pair, err := cfg.Pair()
		if err != nil {
			return exits.Config{}, err
		}
		for id, p := range plan {
			if cfg.Exits[p.ID].Type == "vpn" && c.cfg.Exits[id].Transport != p.ID && !(pair.ID == id && pair.Via == p.ID) {
				return exits.Config{}, errors.New("другой VPN можно выбрать только как резервный транспорт")
			}
		}
		ch.Transports = map[string]transportEdit{}
		for id, parent := range plan {
			e := cfg.Exits[id]
			if e.Transport != parent.ID || e.WiFiOnly != parent.WiFiOnly {
				ch.Transports[id] = transportEdit{Transport: parent.ID, WiFiOnly: &parent.WiFiOnly}
			}
		}
	}
	if err := editTransports(cfg, ch.Transports); err != nil {
		return exits.Config{}, err
	}
	updateAutomaticRoutes(&cfg, c.cfg, func() bool {
		s, err := c.network.send(context.Background(), networkCommand{Action: "status"})
		return err == nil && s.Automatic
	})
	cfg.Groups = ch.Groups
	cfg.Rules = ch.Rules
	cfg.TimeoutSeconds = ch.Timeout
	if ch.Health != nil {
		if b := managedRegistration(c.cfg); b.ID != "" && ch.Health[b.ID].AutoReconnect {
			return exits.Config{}, errors.New("Переподключением управляет служба входа VPN")
		}
		cfg.Health = ch.Health
	}
	for id, raw := range ch.Probes {
		e, ok := cfg.Exits[id]
		if !ok {
			return exits.Config{}, fmt.Errorf("неизвестный выход %s", id)
		}
		if _, err := checkURL(raw); err != nil {
			return exits.Config{}, err
		}
		e.Probe = raw
		cfg.Exits[id] = e
	}
	if cfg.FirstRun && len(ch.ExitEdits) > 0 {
		cfg.FirstRun = false
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return exits.Config{}, err
	}
	cfg, err = exits.Load(bytes.NewReader(data))
	if err != nil {
		return exits.Config{}, err
	}
	if err := checkPair(cfg, c.peerID); err != nil {
		return exits.Config{}, err
	}
	if err := validateDevices(cfg, c.devices); err != nil {
		return exits.Config{}, err
	}
	if ch.Apply {
		if (len(ch.Transports) > 0 || ch.Routing != nil) && ch.Reviewed != cfg.Revision() {
			return exits.Config{}, errors.New("повторите проверку изменённой цепочки VPN")
		}
		if err := writeAtomic(c.path+".bak", orig); err != nil {
			return exits.Config{}, err
		}
		_, changed := ch.Transports[c.peerID]
		manage := changed && c.route != nil
		syncNetwork := (len(cfg.SystemRoutes) > 0 || len(c.cfg.SystemRoutes) > 0) && (len(ch.Transports) > 0 || len(ch.ExitEdits) > 0)
		if syncNetwork {
			if _, err := c.networkSync(context.Background(), cfg, false, ""); err != nil {
				return exits.Config{}, err
			}
		}
		rollback := func(err error) error {
			if syncNetwork {
				_, back := c.networkSync(context.Background(), c.cfg, false, "")
				err = errors.Join(err, back)
			}
			if manage {
				if prev := c.route.Sync(c.cfg, false); prev.Error != "" {
					return errors.Join(err, fmt.Errorf("не удалось восстановить маршрут — %s", prev.Error))
				}
			}
			return err
		}
		if manage {
			if res := c.route.Sync(cfg, false); res.Error != "" {
				return exits.Config{}, rollback(errors.New(res.Error))
			}
		}
		if err := writeAtomic(c.path, append(data, '\n')); err != nil {
			return exits.Config{}, rollback(err)
		}
		c.cfg = cfg
		c.network.wake()
	}
	return cfg, nil
}

func checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Fragment != "" || u.RawQuery != "" || strings.Contains(u.Hostname(), ":") {
		return nil, errors.New("Укажите HTTPS-адрес без логина, параметров и фрагмента")
	}
	return u, nil
}
func (c *console) probe(ctx context.Context, via, raw string) (event, error) {
	u, err := checkURL(raw)
	if err != nil {
		return event{}, err
	}
	cfg := c.config()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	target := net.JoinHostPort(u.Hostname(), port)
	order, rule, _ := cfg.SelectRoute(via, target)
	selected := order[0]
	if cfg.Exits[selected].Type == "" && cfg.Groups[selected] == nil {
		return event{}, errors.New("Выход или очередь не найдены")
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		return event{}, errors.New("Слишком много проверок")
	}
	h := &c.history
	e := h.begin(target, selected, "Диагностика", rule)
	start := time.Now()
	budget := 75 * time.Second
	if cfg.Exits[via].Type != "" && via != "auto" {
		budget = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	h.Lock()
	if len(order) > 1 {
		e.GroupOrder = order
	}
	e.URL = u.String()
	h.Unlock()

	first := true
	privateOrigin := false
	dnsTimeout := false
	steps, status, err := diagnostic.Follow(ctx, u.String(), func(req *http.Request, dst string, step *diagnostic.Step) (*http.Response, error) {
		hop := ctx
		if !first {
			// A public site must not be able to redirect the server into
			// the LAN. Keep private access only for the original endpoint.
			var err error
			hop, err = exits.RestrictTargets(ctx, privateOrigin && strings.EqualFold(dst, target))
			if err != nil {
				return nil, err
			}
		}
		hop = exits.ObserveDNS(hop, func(ip string) { step.DNS = ip })
		queue, _, shared := cfg.SelectRoute(via, dst)
		var response *http.Response
		exchange := func(attempt context.Context, conn net.Conn, candidate exits.Result) error {
			if len(candidate.Path) > 0 && c.guard != nil {
				defer c.guard.watch(conn, candidate)()
			}
			if first {
				h.Lock()
				e.DialMS = time.Since(start).Milliseconds()
				e.TLSMS = 0
				h.Unlock()
				attempt = httptrace.WithClientTrace(attempt, &httptrace.ClientTrace{GotConn: func(_ httptrace.GotConnInfo) {
					h.Lock()
					e.TLSMS = time.Since(start).Milliseconds() - e.DialMS
					h.Unlock()
				}})
			}
			var err error
			if deadline, ok := attempt.Deadline(); ok {
				conn.SetDeadline(deadline)
			}
			response, err = diagnostic.Exchange(req.Clone(attempt), conn)
			return err
		}
		var check exits.CheckConnection
		if shared && len(queue) > 1 {
			check = func(conn net.Conn, candidate exits.Result) error {
				attempt, stop := context.WithTimeout(hop, cfg.Timeout())
				defer stop()
				return exchange(attempt, conn, candidate)
			}
		}
		conn, result, err := cfg.ConnectChecked(hop, queue, dst, check)
		dnsTimeout = err != nil && result.DNSTimeout
		step.Exit, step.Device, step.Remote = result.Exit, result.Device, result.Remote
		if first {
			h.Lock()
			e.Result, e.DNS = result, step.DNS
			if err != nil {
				e.DialMS = time.Since(start).Milliseconds()
			}
			h.Unlock()
			ip, _, _ := net.SplitHostPort(result.Remote)
			privateOrigin = net.ParseIP(ip).IsPrivate()
		}
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if check == nil {
			err = exchange(hop, conn, result)
		}
		first = false
		return response, err
	})
	h.Lock()
	e.Steps, e.Status = steps, status
	e.DNSTimeout = dnsTimeout
	h.Unlock()
	if err != nil && (errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)) {
		err = fmt.Errorf("Истекло время проверки сайта (%d с)", int(budget/time.Second))
	}
	return h.finish(e, err), nil
}

func (c *console) state(ctx context.Context) (map[string]any, error) {
	cfg := c.config()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	states, err := cfg.Inventory(ctx)
	if err != nil {
		return nil, err
	}
	cfg.Observe(ctx, states)
	dns := map[string][]string{}
	for _, s := range states {
		if len(s.Devices) > 0 {
			dns[s.ID], _ = cfg.Exits[s.ID].Servers(ctx, s.Devices[0])
		}
	}
	clients, devices := c.clientList()
	c.mu.RLock()
	info := c.serverInfo()
	c.mu.RUnlock()
	primary := ""
	if c.clients != nil {
		primary = c.clients.primary
	}
	var peer *peerroute.Result
	if c.route != nil {
		status := c.route.Status()
		peer = &status
	}
	network := c.networkState(ctx).withDirectPaths(cfg, states)
	return map[string]any{"network": network, "packageVersion": packageVersion(), "queuePaused": c.queueHealth.Paused(states), "health": c.health.snapshot(cfg), "peerRoute": peer, "devices": devices, "clients": clients, "pairEnabled": primary != "", "pairAddress": primary, "serverInfo": info, "host": c.hostname, "since": c.since, "revision": cfg.Revision(), "config": cfg.Workspace(), "media": exits.PhysicalMedia(ctx), "exits": states, "dns": dns, "history": c.history.snapshot()}, nil
}

func (c *console) manage(ctx context.Context, id, action string, apply bool, revision string) (string, error) {
	lock, err := vpnLock()
	if err != nil {
		return "", err
	}
	defer lock.Close()
	cfg := c.config()
	if cfg.Revision() != revision {
		return "", errors.New("Обновите профиль")
	}
	if action == "return" {
		return c.requestReturn(cfg, id, apply)
	}
	e := cfg.Exits[id]
	if action == "launch" {
		// Compatibility with explicitly enabled, older graphical-login units.
		// The portable legacy path is only a filter, never a command.
		if e.Type != "vpn" || e.GatewayClient != "" || e.TrayExecutable == "" || e.Service == "" || e.Transport == "" || e.AutoLink != "" || managedRegistration(cfg).Unit == e.Service {
			return "", errors.New("нет привязки рабочего стола")
		}
		app, err := vpn.Legacy(e.Service, e.TrayExecutable)
		if err != nil {
			return "", err
		}
		if err = cfg.Preflight(ctx, id); err != nil {
			return "", err
		}
		if apply && !app.Running() {
			if err = e.WaitDisconnected(); err != nil {
				return "", err
			}
			if err = app.Start(); err != nil {
				return "", err
			}
		}
		return "Клиент рабочего стола проверен", nil
	}
	exe := e.TrayExecutable
	if exe == "" {
		exe = e.GatewayClient
	}
	if e.Type != "vpn" || exe == "" || action != "connect" && action != "disconnect" {
		return "", errors.New("Недоступное действие")
	}
	t, err := vpn.Find(exe)
	if err != nil {
		return "", err
	}
	current, _, err := t.Action()
	if err != nil {
		return "", err
	}
	if current != action {
		return "", errors.New("Состояние клиента изменилось. Обновите данные.")
	}
	if action == "connect" {
		if e.Transport != "" {
			if err := cfg.Preflight(ctx, id); err != nil {
				return "", err
			}
		}
	} else {
		for other, child := range cfg.Exits {
			if child.Transport == id && child.WaitDisconnected() != nil {
				return "", fmt.Errorf("Сначала отключите %s", other)
			}
		}
	}
	if !apply {
		return "Команда доступна в меню VPN", nil
	}
	if err = t.Set(action == "connect"); err != nil {
		return "", err
	}
	return "Команда отправлена клиенту. Если требуется вход, подтвердите его на сервере.", nil
}

func decode(w http.ResponseWriter, r *http.Request, dst any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("Неверный формат запроса")
	}
	return nil
}
func panelHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func (c *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	panelHeaders(w)
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil || host != "127.0.0.1" || (r.Method == "POST" && r.Header.Get("Origin") != "http://"+r.Host) {
		http.Error(w, "Доступ запрещён", 403)
		return
	}
	localAdmin := subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+c.key)) == 1
	c.panel(w, r, registration{Role: roleAdmin}, localAdmin)
}

func (c *console) panel(w http.ResponseWriter, r *http.Request, actor registration, authenticated bool) {
	if r.Method == "GET" {
		name := r.URL.Path
		if name == "/" {
			name = "/index.html"
		}
		if name == "/index.html" || name == "/app.js" || name == "/app.css" {
			data, err := assets.ReadFile("static" + name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", map[string]string{"/index.html": "text/html; charset=utf-8", "/app.js": "text/javascript", "/app.css": "text/css"}[name])
			w.Write(data)
			return
		}
	}
	if !authenticated {
		http.Error(w, "Откройте панель через SSH заново", 401)
		return
	}
	if actor.Role != roleAdmin && (r.Method != "GET" || r.URL.Path != "/api/state") {
		http.Error(w, "Недостаточно прав", http.StatusForbidden)
		return
	}
	var out any
	var err error
	switch r.Method + " " + r.URL.Path {
	case "GET /api/route-options":
		status, lookupErr := c.network.send(r.Context(), networkCommand{Action: "dnsStatus"})
		// An older helper can still preview an explicit exception.
		if lookupErr != nil || status.DNSBlock == "" {
			status.DNSBlock = "unknown"
		}
		out = map[string]string{"dnsBlock": status.DNSBlock}
	case "GET /api/state":
		var state map[string]any
		if actor.Role == roleAdmin {
			state, err = c.state(r.Context())
			if err == nil {
				state["sshReturn"] = c.sshStatus(r.Context())
				state["recovery"] = c.recovery.snapshot()
				state["desktopVPNs"] = c.desktopSnapshot(c.config())
				cfg, binding := c.config(), localManagedProfile()
				if binding.routeDisabled(cfg) {
					state["managedRouteDisabled"] = binding.ID
				} else if binding.matches(cfg) {
					state["managedVPN"] = binding.send(r.Context(), "status")
				}
			}
		} else {
			state = c.readerState(actor)
		}
		if err == nil {
			state["access"] = map[string]string{"role": actor.Role, "device": actor.ID, "label": actor.Label}
			out = state
		}
	case "POST /api/setup":
		var q setupRequest
		if err = decode(w, r, &q); err == nil {
			out, err = c.setup(r.Context(), q)
		}
	case "POST /api/queue-preview":
		var q queuePreview
		if err = decode(w, r, &q); err == nil {
			out, err = c.previewQueue(q)
		}
	case "POST /api/clients":
		var q clientChange
		if err = decode(w, r, &q); err == nil {
			out, err = c.manageClient(q)
		}
	case "POST /api/probe":
		var q struct{ Via, URL string }
		if err = decode(w, r, &q); err == nil {
			out, err = c.probe(r.Context(), q.Via, q.URL)
		}
	case "POST /api/route-confirm":
		var q routeDecision
		if err = decode(w, r, &q); err == nil {
			out, err = c.finishRoutes(q)
		}
	case "POST /api/dns-binding":
		var req dnsRequest
		if err = decode(w, r, &req); err == nil {
			out, err = c.changeBinding(r.Context(), req)
		}
	case "POST /api/config":
		var ch changes
		if err = decode(w, r, &ch); err == nil {
			if ch.SystemRoutes != nil || ch.BindDNS != "" {
				out, err = c.changeNetwork(r.Context(), ch)
			} else if ch.Release != nil {
				out, err = releaseCommand(r.Context(), *ch.Release, ch.Apply)
			} else if ch.DiscoverExits {
				out = discoverExits(r.Context())
			} else if ch.ServerInfo != nil && ch.Apply {
				out, err = c.updateInfo(*ch.ServerInfo)
			} else if ch.SSHReturn != nil {
				out, err = c.changeSSHReturn(r.Context(), ch)
			} else if !ch.Apply && (len(ch.Transports) > 0 || ch.Routing != nil) {
				out, err = c.preview(r.Context(), ch)
			} else {
				out, err = c.change(ch)
			}
		}
	case "POST /api/managed-vpn":
		var q struct{ ID, Action, Revision string }
		if err = decode(w, r, &q); err == nil {
			out, err = c.managedCommand(r.Context(), q.ID, q.Action, q.Revision)
		}
	case "POST /api/vpn":
		var q struct {
			ID, Action, Revision string
			Apply                bool
		}
		if err = decode(w, r, &q); err == nil {
			out, err = c.manage(r.Context(), q.ID, q.Action, q.Apply, q.Revision)
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func validateDevices(cfg exits.Config, devices []enrollment) error {
	known := map[string]bool{}
	for _, e := range devices {
		if _, ok := known[e.Device]; ok {
			return fmt.Errorf("повтор устройства %s", e.Device)
		}
		known[e.Device] = len(e.Grants) == 0
		if err := e.validate(cfg); err != nil {
			return fmt.Errorf("%s — %w", e.Device, err)
		}
	}
	if cfg.Routing != nil {
		for _, g := range cfg.Routing.RuleGroups {
			if g.Device != "" && !known[g.Device] {
				return fmt.Errorf("неизвестное устройство группы правил %s", g.Name)
			}
		}
	}
	for _, r := range cfg.Rules {
		if r.Device != "" && !known[r.Device] {
			return fmt.Errorf("неизвестное устройство %s", r.Device)
		}
	}
	return nil
}
