package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"strings"
	"time"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
)

type grant struct {
	fallback       bool     // No rule matched.
	inheritQueue   bool     // An explicit rule uses the shared queue.
	FallbackGroups []string `json:"fallbackGroups,omitempty"`
	device.Target
	Via     string `json:"via"`
	Private bool   `json:"private,omitempty"`
	App     string `json:"app,omitempty"`
}
type enrollment struct {
	queueOff                                                              map[string]int
	serial                                                                uint64
	queue                                                                 []string
	access                                                                *interfaceAccess
	tun                                                                   bool
	rulesOnly                                                             []string
	localGroups, localSections                                            bool
	settings                                                              *device.ClientSettings
	managed, allowPrivate, pending, external, externalOnly, externalPanel bool
	publicFallbacks                                                       []string
	Listen                                                                string   `json:"listen"`
	Source                                                                string   `json:"source"`
	Device                                                                string   `json:"device"`
	PublicTCP                                                             string   `json:"publicTCP,omitempty"`
	Checks                                                                []string `json:"checks,omitempty"`
	Grants                                                                []grant  `json:"grants,omitempty"`
	BindingRevision                                                       string   `json:"bindingRevision,omitempty"`
}

func (e enrollment) validate(cfg exits.Config) error {
	dst, err := netip.ParseAddrPort(e.Listen)
	src, err2 := netip.ParseAddr(e.Source)
	if err != nil || dst.Port() < 1024 || !dst.Addr().Is4() || !dst.Addr().IsPrivate() || (!(e.managed && e.Source == "") && (err2 != nil || !src.Is4() || !src.IsPrivate())) || !device.AppName.MatchString(e.Device) || len(e.Grants) > 100 {
		return errors.New("проверьте привязку устройства к частной сети")
	}
	if e.BindingRevision != "" && (len(e.Grants) > 0 || !revisionPattern.MatchString(e.BindingRevision)) {
		return errors.New("некорректная версия привязки")
	}
	seen := map[string]bool{}
	for _, g := range e.Grants {
		key := g.Address + "/" + g.App
		if g.LocalInterface != "" || g.DirectStep != nil || g.DirectLast || g.AppMatch != nil || !device.ValidPattern(g.Address) || seen[key] || g.Rule == "" || len(g.Rule) > 140 || g.App != "" && !device.AppName.MatchString(g.App) || g.Via == "auto" || cfg.Exits[g.Via].Type == "" && cfg.Groups[g.Via] == nil {
			return fmt.Errorf("некорректное разрешение %q", g.Address)
		}
		if err := cfg.ValidateFallbacks(g.Via, g.FallbackGroups); err != nil {
			return err
		}
		seen[key] = true
	}
	if e.PublicTCP != "" && cfg.Groups[e.PublicTCP] == nil {
		return errors.New("неизвестная группа для публичного TCP")
	}
	if len(e.Checks) > 8 {
		return errors.New("слишком много проверок")
	}
	for i, id := range e.queue {
		if cfg.Groups[id] == nil || !e.access.permits(id) || slices.Contains(e.queue[:i], id) || slices.Contains(e.rulesOnly, id) {
			return fmt.Errorf("%s — проверьте интерфейсы в очереди устройства", e.Device)
		}
	}
	if err := cfg.ValidateQueueOff(e.queueOff, e.queue); err != nil {
		return err
	}
	for id := range e.queueOff {
		if e.queue == nil || !e.access.permits(id) || slices.Contains(e.rulesOnly, id) {
			return errors.New("отключать можно только доступный интерфейс своей очереди")
		}
	}
	if err := e.access.validate(cfg); err != nil {
		return err
	}
	policy := e.effective(cfg)
	if len(policy.Grants) == 0 && !e.pending && !(e.managed && e.PublicTCP != "") {
		return fmt.Errorf("%s — добавьте активное правило или разрешите публичный TCP вне правил", e.Device)
	}
	if len(policy.Grants) > 100 {
		return fmt.Errorf("%s — разрешено до 100 активных условий", e.Device)
	}
	for i, addr := range e.Checks {
		a, err := device.Address(addr)
		if err != nil || a != addr || !strings.HasSuffix(a, ":443") {
			return errors.New("нужно контрольное имя:443")
		}
		if _, ok := policy.selectGrant(addr, "mpcapture"); !e.managed && (!ok || i == 0 && !policy.protected(addr)) {
			return fmt.Errorf("не разрешена проверка %s", addr)
		}
	}
	return nil
}

var revisionPattern = regexp.MustCompile("^[a-f0-9]{64}$")

// Old enrollments with grants remain isolated until explicitly imported.
func (e enrollment) effective(cfg exits.Config) enrollment {
	if len(e.Grants) > 0 {
		return e
	}
	if e.PublicTCP != "" {
		order := cfg.DefaultQueue(e.PublicTCP)
		e.PublicTCP, e.publicFallbacks = order[0], order[1:]
	}
	// Only address matches inherit device access, including rules using the shared queue.
	// The public fallback in selectNetwork always has Private=false.
	for _, scope := range []string{e.Device, ""} {
		for _, r := range cfg.Ordered(scope) {
			via, rest := cfg.RuleQueue(r)
			e.Grants = append(e.Grants, grant{
				Target: r.Target(), App: r.App, Private: e.allowPrivate && r.Match != "",
				Via: via, FallbackGroups: rest, inheritQueue: r.UsesDefaultQueue(),
			})
		}
	}
	return e
}
func (e enrollment) protected(addr string) bool {
	host, _, _ := net.SplitHostPort(addr)
	for _, g := range e.Grants {
		if g.MatchesHost(host) {
			return true
		}
	}
	return false
}

// Only matching grants compete. A protected host never falls through to
// public TCP when no grant allows the requested port and application.
func (e enrollment) selectGrant(addr, app string) (grant, bool) {
	return e.selectNetwork(addr, app, "tcp4")
}
func (e enrollment) selectNetwork(addr, app, network string) (grant, bool) {
	return e.selectProcess(addr, app, network, nil)
}
func (e enrollment) selectProcess(addr, app, network string, identity *device.AppIdentity) (grant, bool) {
	if !device.ValidNetwork(network) {
		return grant{}, false
	}
	udp, v6 := network[:3] == "udp", network[3] == '6'
	if (udp || v6) && (e.settings == nil || e.settings.Scope == "proxy" || udp && e.settings.UDP == "" || v6 && !e.settings.IPv6) {
		return grant{}, false
	}
	canonical, err := device.Address(addr)
	if err != nil || canonical != addr {
		return grant{}, false
	}
	host, _, _ := net.SplitHostPort(addr)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() != v6 {
		return grant{}, false
	}
	index, protected := device.SelectRule(e.Grants, func(g grant) device.Target {
		g.Target.App = g.App
		return g.Target
	}, addr, app, network, identity)
	if !protected && !device.PublicAllowed(addr, network, e.PublicTCP != "", e.settings) {
		return grant{}, false
	}
	if index >= 0 {
		t := e.Grants[index]
		e.restrict(&t)
		return t, t.LocalInterface != "" || t.DirectStep != nil || t.Via != ""
	}
	if !protected {
		t := grant{fallback: true, Target: device.Target{Address: addr, Rule: "Остальной " + strings.ToUpper(network[:3])}, Via: e.PublicTCP, FallbackGroups: e.publicFallbacks}
		e.restrict(&t)
		return t, t.Via != ""
	}
	return grant{}, false
}

type remoteFlow struct {
	identity *device.AppIdentity
	device.Decision
	grant      grant
	deviceName string
}
type requestKey struct{}
type gateway struct {
	server
	profile enrollment
	slots   chan struct{}
}

// Binding revisions identify the authenticated session only. Every CONNECT
// selects from the current immutable rule snapshot, even for older clients.
func (e enrollment) revision(c exits.Config) string {
	if e.BindingRevision != "" {
		return e.BindingRevision
	}
	b, _ := json.Marshal(e)
	if len(e.Grants) > 0 {
		b = append(b, c.Revision()...)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (g *gateway) session(c exits.Config) device.Session {
	e := g.profile
	s := device.Session{Targets: []device.Target{}, TUN: e.tun, AppIdentities: true, Settings: e.settings, External: e.external, ExternalPanel: e.externalPanel, Checks: e.Checks, PublicTCP: e.PublicTCP != "", Device: e.Device, Revision: e.revision(c)}
	s.AndroidV3 = true
	s.DNSFamily = true
	s.QueueOnly = true
	policy := e.effective(c)
	grants := policy.Grants
	enabled := e.managed && e.localGroups && len(e.Grants) == 0
	// A non-selectable primary tells existing capture workers that toggling
	// a queue member must not tear down this explicit flow. An empty primary
	// would make them track the entire queue, including while dialing.
	pinned := "@rule"
	for c.Groups[pinned] != nil {
		pinned += "@"
	}
	var queued bool
	if enabled && policy.PublicTCP != "" {
		fallback := grant{fallback: true, Via: policy.PublicTCP, FallbackGroups: policy.publicFallbacks}
		e.restrict(&fallback)
		if fallback.Via != "" {
			s.DefaultQueue = append([]string{fallback.Via}, fallback.FallbackGroups...)
		}
		queued = true
	}
	for _, item := range grants {
		if item.DirectStep != nil {
			e.restrict(&item)
		}
		t := item.Target
		if e.managed && len(e.Grants) == 0 {
			if t.LocalInterface != "" || t.DirectStep != nil {
				s.AllowPrivate = e.allowPrivate
			}
			t.App = item.App
			// Older clients must never interpret a signed selector as a name-only bypass.
			if t.AppMatch != nil {
				t.App = "#signed"
			}
		}
		// Older clients treat a disabled Primary as permission to bypass
		// the server (including DNS). A mixed route carries its own explicit permission.
		t.Primary = ""
		if enabled && !item.inheritQueue && t.LocalInterface == "" {
			t.Primary = pinned
		}
		if enabled && !queued && item.inheritQueue {
			e.restrict(&item)
			if item.Via != "" {
				s.DefaultQueue = append([]string{item.Via}, item.FallbackGroups...)
			}
			queued = true
		}
		s.Targets = append(s.Targets, t)
	}
	if queued {
		// The default order is not a permission list. Old grants only allow
		// reordering existing entries. Expanding the pool requires explicit
		// delegation and cannot reopen an intentionally closed device queue.
		s.QueueGroups = append([]string{}, s.DefaultQueue...)
		off := e.queueOff
		if e.queue == nil && c.Routing != nil {
			off = c.Routing.QueueOff
		}
		for _, id := range slices.Sorted(maps.Keys(c.Groups)) {
			if !e.access.permits(id) {
				continue
			}
			name := id
			if c.Routing != nil && c.Routing.Names[id] != "" {
				name = c.Routing.Names[id]
			}
			if !slices.Contains(s.DefaultQueue, id) {
				_, disabled := off[id]
				if !e.localSections || len(s.DefaultQueue) == 0 || disabled ||
					slices.Contains(e.rulesOnly, id) || e.access != nil && !slices.Contains(e.access.Queue, id) {
					s.Outside = append(s.Outside, device.OutsideGroup{ID: id, Name: name, Disabled: disabled})
					continue
				}
				s.QueueGroups = append(s.QueueGroups, id)
			}
			s.Groups = append(s.Groups, device.Group{ID: id, Name: name})
		}
	}
	if len(e.Grants) == 0 {
		data, _ := json.Marshal([]any{grants, e.tun, e.Checks, policy.PublicTCP, policy.publicFallbacks, s.Groups, s.Targets, s.AllowPrivate, s.DefaultQueue, s.QueueGroups, s.QueueOnly, s.Outside})
		s.RulesRevision = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	return s
}

var flowPattern = regexp.MustCompile("^[a-f0-9]{32}$")

func (g *gateway) applyQueue(t *grant, cfg exits.Config, queue, skip string) ([]string, int, error) {
	e := g.profile
	e.restrict(t)
	if t.Via == "" {
		return nil, 403, errors.New("нет разрешённого интерфейса для запроса")
	}
	if !t.fallback && !t.inheritQueue {
		return nil, 0, nil
	}
	if queue != "" || skip != "" {
		return t.applyPreferences(g.session(cfg), queue, skip)
	}
	if e.managed && e.localGroups && len(e.Grants) == 0 && cfg.Groups[t.Via] != nil {
		return append([]string{t.Via}, t.FallbackGroups...), 0, nil
	}
	return nil, 0, nil
}

// Apply device preferences only after authorization and rule matching. The
// device order never replaces an explicit route or expands its permissions.
func (t *grant) applyPreferences(s device.Session, queue, skip string) ([]string, int, error) {
	if !t.fallback && !t.inheritQueue {
		return append([]string{t.Via}, t.FallbackGroups...), 0, nil
	}
	if queue != "" {
		order, err := s.ClientQueue(queue)
		if err != nil {
			return nil, 409, err
		}
		if len(order) == 0 {
			return nil, 403, errors.New("общая очередь пуста")
		}
		t.Via, t.FallbackGroups = order[0], order[1:]
	}
	groups := append([]string{t.Via}, t.FallbackGroups...)
	if skip != "" {
		disabled, err := s.Exclusions(skip)
		if err != nil {
			return nil, 409, err
		}
		if !t.excludeGroups(disabled) {
			return nil, 403, errors.New("нет включённых групп для запроса")
		}
	}
	return groups, 0, nil
}

func (t *grant) excludeGroups(skip map[string]bool) bool {
	if !t.inheritQueue && !t.fallback {
		return true
	}
	var order []string
	for _, id := range append([]string{t.Via}, t.FallbackGroups...) {
		if !skip[id] {
			order = append(order, id)
		}
	}
	if len(order) == 0 {
		return false
	}
	t.Via, t.FallbackGroups = order[0], order[1:]
	return true
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Private listener only. No forwarding of administrative or local headers.
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !((!g.profile.externalOnly && (ip == g.profile.Source || g.profile.managed && sourceAllowed(g.profile.Source, ip))) || g.profile.managed && g.profile.external && externalSource(ip)) {
		http.Error(w, "неизвестное устройство", 403)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 || r.URL.RawQuery != "" || r.URL.User != nil || r.ProtoMajor != 1 {
		http.Error(w, "неверный запрос", 400)
		return
	}
	for k, vs := range r.Header {
		if strings.HasPrefix(k, "X-Mp-") && (len(vs) != 1 || k != "X-Mp-Revision" && k != "X-Mp-Flow" && k != "X-Mp-Version" && k != "X-Mp-App" && k != device.IdentityHeader && k != "X-Mp-Network" && k != "X-Mp-Skip" && k != "X-Mp-Queue" && k != device.StageHeader && k != "X-Mp-Dns-Family") {
			http.Error(w, "недопустимый заголовок", 400)
			return
		}
	}
	cfg := g.config()

	if r.Method == "GET" && r.RequestURI == "/v1/session" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(g.session(cfg))
		return
	}
	network := r.Header.Get("X-MP-Network")
	version := r.Header.Get("X-MP-Version")
	if version == "1" && network == "" {
		network = "tcp4"
	} else if version != "2" || !device.ValidNetwork(network) {
		http.Error(w, "неизвестный транспорт", 400)
		return
	}
	if r.Method != "CONNECT" || r.RequestURI != r.Host || !flowPattern.MatchString(r.Header.Get("X-MP-Flow")) {
		http.Error(w, "требуется CONNECT", 400)
		return
	}
	revision := g.profile.revision(cfg)
	if revision != r.Header.Get("X-MP-Revision") {
		http.Error(w, "изменился профиль, переподключите клиент", 409)
		return
	}
	app, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-MP-App"))
	if err != nil || !device.AppName.Match(app) {
		http.Error(w, "неизвестный формат приложения", 400)
		return
	}
	identity, err := device.ParseAppIdentity(r.Header.Get(device.IdentityHeader))
	if err != nil || !identity.ValidFor(string(app)) {
		http.Error(w, "неверные данные приложения", 400)
		return
	}
	if target, allowed := g.profile.effective(cfg).selectProcess(r.Host, string(app), network, identity); allowed {
		queue, skip := r.Header.Get("X-MP-Queue"), r.Header.Get("X-MP-Skip")
		if stage := r.Header.Get(device.StageHeader); stage != "" {
			if target.DirectStep == nil || !target.selectStage(stage, g.session(cfg).RulesRevision) {
				http.Error(w, "порядок подключений изменился, обновите правила", 409)
				return
			}
		}
		if target.LocalInterface != "" || target.Via == "" {
			http.Error(w, "правило требует прямого выхода с устройства. Обновите клиент и правила", 409)
			return
		}
		groups, status, err := g.applyQueue(&target, cfg, queue, skip)
		if target.fallback || target.inheritQueue {
			g.reportQueue(cfg, target, queue != "" || skip != "", status)
		}
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		select {
		case g.slots <- struct{}{}:
			defer func() { <-g.slots }()
		default:
			http.Error(w, "достигнут лимит соединений", 429)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
		defer cancel()
		ctx, err = exits.RestrictTargets(ctx, target.Private)
		if err != nil {
			http.Error(w, "ошибка проверки адресов", 503)
			return
		}
		ctx = exits.WithNetwork(ctx, network)
		f := &remoteFlow{identity: identity, Decision: device.Decision{Network: network, Flow: r.Header.Get("X-MP-Flow"), Target: r.Host, App: string(app), Rule: target.Rule, Revision: revision}, grant: target, deviceName: g.profile.Device}
		f.Groups = groups
		f.Shared = target.fallback || target.inheritQueue
		g.server.serve(w, r.WithContext(context.WithValue(ctx, requestKey{}, f)), cfg)
		return
	}
	http.Error(w, "назначение не разрешено профилем устройства", 403)
}

func loadEnrollment(path string) (enrollment, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return enrollment{}, err
	}
	var e enrollment
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&e) != nil || dec.Decode(new(any)) != io.EOF {
		return enrollment{}, errors.New("ошибка файла разрешений")
	}
	// Validate the effective registration after loading the persistent registry.
	return e, nil
}

func deviceListener(path string, e enrollment, panel *console) (net.Listener, *http.Server, error) {
	dir := filepath.Dir(path)
	var cfg *tls.Config
	var err error
	if path == "" {
		cfg, err = device.ServerTLS(filepath.Join(filepath.Dir(panel.path), "clients.pem"))
	} else {
		cfg, err = device.TLS(filepath.Join(dir, "identity.pem"), filepath.Join(dir, "client.crt"), true)
	}
	if err != nil {
		return nil, nil, err
	}
	l, err := exits.ListenDevice(e.Listen)
	if err != nil {
		return nil, nil, err
	}
	h := &gateway{server{panel}, e, make(chan struct{}, 128)}
	srv := &http.Server{Handler: h, ReadTimeout: 10 * time.Second, ReadHeaderTimeout: 6 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096}
	if len(e.Grants) == 0 && panel.clients != nil {
		l = &remoteListener{Listener: l}
		cfg = panel.clientTLS(cfg, e.Listen)
		srv.Handler = panel.clientHandler(e.Listen)
		srv.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, incomingConn{}, conn)
		}
	}
	return tls.NewListener(l, cfg), srv, nil
}

// A client may ask only for a contiguous part of the matched, authorized
// order. Without a stage, older clients keep the complete server order.
func (t *grant) selectStage(stage, revision string) bool {
	order := append([]string{t.Via}, t.FallbackGroups...)
	if revision == "" || t.Via == "" || t.inheritQueue || t.fallback || !t.DirectStep.Valid(len(order)) {
		return false
	}
	cut := t.DirectStep.Position - 1
	switch stage {
	case "before:" + revision:
		order = order[:cut]
	case "after:" + revision:
		order = order[cut:]
	default:
		return false
	}
	if len(order) == 0 {
		return false
	}
	t.Via, t.FallbackGroups = order[0], order[1:]
	return true
}
