package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/exits"
)

type setupEndpoint struct {
	Host     string `json:"host"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// A single established public peer is a hint, never authorization to pin an IP.
// Do not send unrelated sockets or ambiguous peers to the panel.
func endpointHint(raw, unit string) *setupEndpoint {
	if unit == "" {
		return nil
	}
	var one *setupEndpoint
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || f[6] != "cgroup:/system.slice/"+unit || f[1] != "ESTAB" || (f[0] != "tcp" && f[0] != "udp") {
			continue
		}
		host, port, err := net.SplitHostPort(f[5])
		if err != nil {
			return nil
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !device.ExternalIPv4(ip) {
			continue
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil
		}
		found := setupEndpoint{host, f[0], n}
		if one != nil && *one != found {
			return nil
		}
		one = &found
	}
	return one
}
func setupLinks(ctx context.Context) []exitCandidate {
	links := discoverExits(ctx)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ss, _ := exec.CommandContext(ctx, "ss", "-Hntu", "--cgroup").Output()
	for i, l := range links {
		if l.AutoLink != "" {
			links[i].Endpoint = endpointHint(string(ss), l.Unit)
		}
	}
	return links
}

type setupInterface struct {
	Name, Device, AutoLink, Probe string
	Physical, AutoGateway         bool
	Gateway                       *setupEndpoint
}
type setupRequest struct {
	SkipSites                         bool
	Action, Revision, Reviewed, Probe string
	Interfaces                        []setupInterface
}
type setupCheck struct {
	Name   string   `json:"name"`
	Device string   `json:"device"`
	DNS    []string `json:"dns"`
	HTTPS  string   `json:"https"`
	Error  string   `json:"error,omitempty"`
}
type setupReview struct {
	Reviewed     string             `json:"reviewed"`
	Routes       []networkRow       `json:"routes"`
	Checks       []setupCheck       `json:"checks"`
	Confirmation *routeConfirmation `json:"confirmation,omitempty"`
}

// Reconstruct from disk and verified inventory. The wizard cannot replace
// existing rules, issue service commands or inject arbitrary route types.
func setupProfile(orig []byte, q setupRequest, links []exitCandidate) (exits.Config, error) {
	cfg, err := exits.Load(bytes.NewReader(orig))
	if err != nil {
		return cfg, err
	}
	if !cfg.FirstRun || cfg.Revision() != q.Revision || len(cfg.Exits) != 1 || cfg.Exits["direct"].Type != "physical" || len(cfg.SystemRoutes) > 0 || cfg.Routing == nil || len(q.Interfaces) > 16 {
		return cfg, errors.New("профиль изменился. Обновите страницу или откройте настройки интерфейсов")
	}
	cfg.FirstRun = false
	base := cfg.Exits["direct"]
	if q.Probe != "" {
		if _, err := checkURL(q.Probe); err != nil {
			return cfg, err
		}
		base.Probe = q.Probe
		cfg.Exits["direct"] = base
	}
	for _, in := range q.Interfaces {
		var match *exitCandidate
		for i, l := range links {
			if in.AutoLink != "" && in.AutoLink == l.AutoLink || in.AutoLink == "" && l.Kind == "manual" && l.Device == in.Device {
				if match != nil {
					return cfg, errors.New("неоднозначная привязка VPN")
				}
				match = &links[i]
			}
		}
		if match == nil || in.Physical && !match.Physical {
			return cfg, errors.New("сеть изменилась. Повторите поиск интерфейсов")
		}
		edit := exitEdit{Kind: match.Kind, AutoLink: match.AutoLink, Physical: in.Physical}
		key := in.AutoLink
		if edit.Kind == "manual" {
			edit.Device = match.Device
			key = "manual:" + edit.Device
		}
		e, err := edit.bind(exits.Exit{}, "direct", true)
		if err != nil {
			return cfg, err
		}
		if _, err = checkURL(in.Probe); err != nil {
			return cfg, err
		}
		e.Probe = in.Probe
		// Stable through review, retry and a change of the current tun number.
		suffix := fmt.Sprintf("%x", sha256.Sum256([]byte(key)))[:24]
		id, path, group := "vpn-"+suffix, "path-"+suffix, "connection-"+suffix
		if _, ok := cfg.Exits[id]; ok {
			return cfg, errors.New("интерфейс выбран дважды")
		}
		cfg.Exits[id] = e
		cfg.Groups[group] = []string{path}
		cfg.Routing.Chains[path] = []string{id}
		if e.Transport != "" {
			cfg.Routing.Chains[path] = []string{e.Transport, id}
		}
		for _, k := range []string{id, path, group} {
			cfg.Routing.Names[k] = strings.TrimSpace(in.Name)
		}
		if in.AutoGateway {
			if in.Gateway != nil {
				return cfg, errors.New("выберите один режим маршрута")
			}
			cfg.SystemRoutes = append(cfg.SystemRoutes, exits.SystemRoute{Kind: "gateway", Exit: id, Auto: true})
		} else if g := in.Gateway; g != nil {
			route := exits.SystemRoute{Kind: "gateway", Exit: id, Protocol: g.Protocol, Host: strings.TrimSpace(g.Host), Port: g.Port}
			if e.Transport == "" {
				route.Via = "direct"
			}
			cfg.SystemRoutes = append(cfg.SystemRoutes, route)
		}
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	return exits.Load(bytes.NewReader(data))
}
func setupChecks(ctx context.Context, cfg exits.Config, skipSites bool) ([]setupCheck, error) {
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	states, err := cfg.Inventory(ctx)
	if err != nil {
		return nil, err
	}
	checks := make([]setupCheck, len(states))
	var group sync.WaitGroup
	for i, state := range states {
		group.Add(1)
		go func() {
			defer group.Done()
			v := &checks[i]
			v.Name = cfg.Routing.Names[state.ID]
			if state.Error != "" || len(state.Devices) == 0 {
				v.Error = "Интерфейс недоступен. " + state.Error
				return
			}
			v.Device = state.Devices[0]
			v.DNS, _ = cfg.Exits[state.ID].Servers(ctx, v.Device)
			if skipSites {
				v.HTTPS = "Проверка сайта отложена"
				return
			}
			msg, err := healthRequest(ctx, cfg, state.ID, state.Probe)
			if err != nil {
				v.Error = err.Error()
				return
			}
			v.HTTPS = msg
		}()
	}
	group.Wait()
	return checks, nil
}
func (c *console) setup(ctx context.Context, q setupRequest) (any, error) {
	base := c.config()
	if !base.FirstRun {
		return nil, errors.New("первичная настройка уже завершена")
	}
	if q.Action == "discover" {
		return setupLinks(ctx), nil
	}
	if q.Action != "preview" && q.Action != "test" {
		return nil, errors.New("неизвестный этап настройки")
	}
	orig, err := os.ReadFile(c.path)
	if err != nil {
		return nil, err
	}
	var links []exitCandidate
	if len(q.Interfaces) > 0 {
		links = discoverExits(ctx)
	}
	cfg, err := setupProfile(orig, q, links)
	if err != nil {
		return nil, err
	}
	plan := setupReview{}
	var digest string
	if len(cfg.SystemRoutes) > 0 {
		status, err := c.networkSync(ctx, cfg, true, "")
		if err != nil {
			return nil, err
		}
		for i, row := range status.Rows {
			if row.Waiting != "" && cfg.SystemRoutes[i].Auto {
				return nil, fmt.Errorf("%s — %s. Подключите VPN и повторите проверку или выберите ручной ввод", cfg.Routing.Names[cfg.SystemRoutes[i].Exit], row.Waiting)
			}
			if row.Waiting != "" || len(row.Addresses) == 0 || row.Device == "" {
				return nil, errors.New("нет подтверждённого маршрута к шлюзу. Проверьте адрес и DNS")
			}
		}
		digest = status.Reviewed
		plan.Routes = status.Rows
	}
	if q.SkipSites && len(cfg.SystemRoutes) > 0 {
		return nil, errors.New("для изменения маршрутов нужна проверка связи")
	}
	plan.Reviewed = networkReview(cfg, strconv.FormatBool(q.SkipSites)+digest)
	if q.Action == "preview" {
		if c.config().Revision() != q.Revision {
			return nil, errors.New("обновите профиль")
		}
		return plan, nil
	}
	if q.Reviewed != plan.Reviewed {
		return nil, errors.New("план изменился. Проверьте маршруты заново")
	}
	p, err := c.startSetup(ctx, cfg, orig, q.Revision, digest)
	if err != nil {
		return nil, err
	}
	plan.Checks, err = setupChecks(ctx, cfg, q.SkipSites)
	failed := err != nil || ctx.Err() != nil
	for _, row := range plan.Checks {
		failed = failed || row.Error != ""
	}
	if failed {
		_, back := c.finishRoutes(routeDecision{ID: p.info.ID, Action: "rollback"})
		return plan, errors.Join(err, ctx.Err(), back)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.network.pending != p {
		return nil, errors.New("временная проверка завершилась. Повторите проверку")
	}
	p.ready = true
	plan.Confirmation = &p.info
	return plan, nil
}

func (c *console) startSetup(ctx context.Context, cfg exits.Config, orig []byte, revision, digest string) (*routeTrial, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	current, err := os.ReadFile(c.path)
	if err != nil || !bytes.Equal(current, orig) || c.cfg.Revision() != revision || !c.cfg.FirstRun || c.network.pending != nil || c.trial != nil {
		return nil, errors.New("идёт другая настройка или изменился профиль")
	}
	if err := validateDevices(cfg, c.devices); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	lock, err := vpnLock()
	if err != nil {
		return nil, err
	}
	if len(cfg.SystemRoutes) > 0 {
		if _, err = c.networkSync(ctx, cfg, false, digest); err != nil {
			_, back := c.networkSync(context.Background(), c.cfg, false, "")
			lock.Close()
			return nil, errors.Join(err, back)
		}
	}
	var id [16]byte
	rand.Read(id[:])
	p := &routeTrial{setupDigest: digest, setup: true, info: routeConfirmation{ID: fmt.Sprintf("%x", id), Until: time.Now().Add(time.Minute).UnixMilli()}, cfg: cfg, orig: orig, data: append(data, '\n'), lock: lock}
	c.network.pending = p
	p.timer = time.AfterFunc(time.Minute, func() { c.finishRoutes(routeDecision{ID: p.info.ID, Action: "rollback"}) })
	return p, nil
}
