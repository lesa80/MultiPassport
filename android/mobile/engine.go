package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
	"golang.org/x/sys/unix"
	"multipassport.local/v2/internal/checks"
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/panel"
	"multipassport.local/v2/macclient/capture/packet"
)

// Calls except Cancel are serialized by VpnService. A new attempt retains the
// synthetic address table for applications which cached answers before roaming.
type Engine struct {
	dir         string
	platform    Platform
	client      device.Client
	names       *packet.Names
	ctx         context.Context
	cancel      context.CancelFunc
	stop        func()
	panelMu     sync.Mutex
	panelCancel context.CancelFunc
	started     int64
	reporting   sync.Mutex
	udpMu       sync.Mutex
	udpCtx      context.Context
	stopUDP     context.CancelFunc
}

func NewEngine(dir string, p Platform) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{dir: dir, platform: p, ctx: ctx, cancel: cancel}
}
func (e *Engine) Cancel() { e.cancel() }
func (e *Engine) Close() {
	e.Cancel()
	e.panelMu.Lock()
	stop, cancelPanel := e.stop, e.panelCancel
	e.stop, e.panelCancel = nil, nil
	e.panelMu.Unlock()
	if cancelPanel != nil {
		cancelPanel()
	}
	if stop != nil {
		stop()
	}
}

// ReuseNames preserves synthetic IP assignments across physical networks.
// Called after Connect and before Start, after cancelling the old worker.
func (e *Engine) ReuseNames(previous *Engine) {
	if previous == nil || previous.names == nil || e.names == nil || previous.dir != e.dir {
		return
	}
	s := e.names.Policy()
	// A cancelled poll may still be completing on a worker thread.
	previous.udpMu.Lock()
	defer previous.udpMu.Unlock()
	if previous.names.Policy().Revision != s.Revision {
		return
	}
	previous.names.Replace(s)
	e.names = previous.names
}

func validate(s device.Session) error {
	if !s.PublicTCP || len(s.Checks) < 1 || len(s.Checks) > 8 || s.Settings != nil && s.Settings.Scope != "full" {
		return errors.New("Требуется режим «Весь публичный TCP» и контрольный адрес")
	}
	if s.Settings != nil && s.Settings.IPv6 {
		return errors.New("Для этой сборки отключите IPv6 в настройках телефона на сервере")
	}
	return nil
}
func (e *Engine) Connect(extra string) error {
	p := e.platform
	c, s, err := device.ConnectSealed(e.ctx, e.dir, extra, p, func(ctx context.Context, _, host string) ([]netip.Addr, error) {
		return lookup(ctx, p, host, "")
	}, func(c *device.Client) error {
		c.Prepare = func(d *net.Dialer) { d.Control = physical(p, "").Control }
		c.DialLocal = func(ctx context.Context, d device.Decision, private bool, kind string) (net.Conn, device.Decision, error) {
			return direct(ctx, p, d, private, kind)
		}
		return nil
	})
	if err != nil {
		return err
	}
	c.DNSCache = &device.FamilyCache{}
	e.client = c
	e.names = packet.NewNames(s, true)
	if err = validate(s); err != nil {
		return err
	}
	_, check, err := s.HealthCheck(e.dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.ctx, 13*time.Second)
	defer cancel()
	for _, addr := range s.Checks {
		if !check(addr) {
			continue
		}
		res := checks.Check(ctx, c, s, e.dir, addr, "tcp4", true)
		if res.Error != "" {
			return errors.New("Проверка " + addr + " · " + res.Error)
		}
		break
	}
	return e.ctx.Err()
}

func (e *Engine) Snapshot() string {
	if e.names == nil {
		return ""
	}
	s := e.names.Policy()
	data, _ := json.Marshal(struct {
		ServerName, Device, Revision, RulesRevision string
		Groups                                      []device.Group
		DefaultQueue, QueueGroups                   []string
		Settings                                    *device.ClientSettings
		Remote, Panel                               bool
	}{device.ServerLabel(e.dir), s.Device, s.Revision, s.RulesRevision, s.Groups, s.DefaultQueue, s.QueueGroups, s.Settings, device.ExternalEndpoint(e.client.Endpoint), !device.ExternalEndpoint(e.client.Endpoint) || s.ExternalPanel})
	return string(data)
}

// A DNS answer or an open port alone must never displace a working VPN.
func (e *Engine) LocalAvailable(extra string) bool {
	if e.names == nil || !device.ExternalEndpoint(e.client.Endpoint) {
		return false
	}
	ctx, cancel := context.WithTimeout(e.ctx, 6*time.Second)
	defer cancel()
	s, err := e.client.LocalSession(ctx, e.dir, extra, func(ctx context.Context, _, host string) ([]netip.Addr, error) {
		return lookup(ctx, e.platform, host, "")
	})
	return err == nil && ctx.Err() == nil && validate(s) == nil && s.Revision == e.names.Policy().Revision
}

func (e *Engine) ProbeName() string {
	s := e.names.Policy()
	_, check, err := s.HealthCheck(e.dir)
	if err != nil {
		return ""
	}
	for _, target := range s.Checks {
		host, port, _ := net.SplitHostPort(target)
		if port == "443" && net.ParseIP(host) == nil && check(target) {
			return host
		}
	}
	return ""
}

func androidOwner(raw string, supported bool) device.Process {
	name, fields, _ := strings.Cut(raw, "|")
	if !device.AppName.MatchString(name) {
		return device.Process{Name: "Android"}
	}
	p := device.Process{Name: name}
	hash, label, ok := strings.Cut(fields, "|")
	if !supported || !ok {
		return p
	}
	id := &device.AppIdentity{Application: name, Code: name, Team: "sha256:" + hash}
	if device.AppName.MatchString(label) {
		id.Label = label
	}
	if id.ValidFor(name) {
		p.Identity = id
	}
	return p
}

// Start owns the detached duplicate even on error. Nonblocking descriptors
// let Go interrupt a pending read on shutdown.
func (e *Engine) Start(fd int) error {
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return err
	}
	f := os.NewFile(uintptr(fd), "android-tun")
	if e.stop != nil || e.names == nil || e.ctx.Err() != nil {
		f.Close()
		return errors.New("нет активного сеанса")
	}
	link, err := iobased.New(f, 1500, 0)
	if err != nil {
		f.Close()
		return err
	}
	proc := func(proto int) func(string, string) device.Process {
		return func(src, dst string) device.Process {
			s := e.names.Policy()
			return androidOwner(e.platform.Owner(proto, src, dst), s.AppIdentities && s.AndroidV3)
		}
	}
	h := &packet.Handler{Names: e.names, Peer: netip.MustParseAddr("198.18.0.2"), Client: e.client, Dir: e.dir, Slots: make(chan struct{}, 128), Owner: proc(6), UDPOwner: proc(17), Emit: func(any) {}}
	h.Flows.Dir = e.dir
	e.udpCtx, e.stopUDP = context.WithCancel(e.ctx)
	h.UDPSession = e.datagramSession
	stack, err := core.CreateStack(&core.Config{LinkEndpoint: link, TransportHandler: h})
	if err != nil {
		f.Close()
		return err
	}
	e.started = time.Now().UnixMilli()
	// Release the duplicate immediately on cancellation, even during an Android TLS probe.
	stopClose := context.AfterFunc(e.ctx, func() { f.Close() })
	e.stop = func() { stopClose(); f.Close(); stack.Close(); link.Wait() }
	return nil
}

func (e *Engine) datagramSession() (context.Context, device.Session) {
	e.udpMu.Lock()
	defer e.udpMu.Unlock()
	return e.udpCtx, e.names.Policy()
}

func (e *Engine) replacePolicy(s device.Session) {
	e.udpMu.Lock()
	defer e.udpMu.Unlock()
	if e.ctx.Err() != nil {
		return
	}
	old := e.names.Policy()
	if (old.Settings == nil) != (s.Settings == nil) ||
		old.Settings != nil && old.Settings.UDP != s.Settings.UDP {
		e.stopUDP()
		e.udpCtx, e.stopUDP = context.WithCancel(e.ctx)
	}
	e.names.Replace(s)
}

func (e *Engine) Poll() error {
	ctx, cancel := context.WithTimeout(e.ctx, 8*time.Second)
	defer cancel()
	s, err := e.client.Session(ctx)
	if err != nil {
		return err
	}
	if err = validate(s); err != nil {
		return err
	}
	old := e.names.Policy()
	if old.Revision != s.Revision {
		return errors.New("Привязка устройства изменилась")
	}
	e.replacePolicy(s)
	e.panelMu.Lock()
	defer e.panelMu.Unlock()
	if !s.ExternalPanel && device.ExternalEndpoint(e.client.Endpoint) && e.panelCancel != nil {
		e.panelCancel()
		e.panelCancel = nil
	}
	return nil
}
func (e *Engine) Report(tun, stats string, build int) {
	if !e.reporting.TryLock() {
		return
	}
	s := e.names.Policy()
	report := device.Runtime{Scope: "full", Build: "Android " + strconv.Itoa(build), State: "connected", DNS: true, Remote: device.ExternalEndpoint(e.client.Endpoint), Started: e.started, Interface: tun, Domains: len(e.names.Suffixes()), Recover: true, Resume: true}
	if s.AndroidV3 {
		var counters device.AndroidStats
		if json.Unmarshal([]byte(stats), &counters) == nil {
			report.Android = &counters
		}
	}
	if v := s.Settings; v != nil {
		report.UDP = v.UDP
		report.Recover = v.Recover
		report.Resume = v.Resume
	}
	go func() {
		defer e.reporting.Unlock()
		ctx, cancel := context.WithTimeout(e.ctx, 24*time.Second)
		defer cancel()
		_ = checks.Sync(ctx, e.client, s, e.dir, report)
	}()
}
func (e *Engine) Panel() (string, error) {
	e.panelMu.Lock()
	defer e.panelMu.Unlock()
	if e.stop == nil || device.ExternalEndpoint(e.client.Endpoint) && !e.names.Policy().ExternalPanel {
		return "", errors.New("Доступ к панели закрыт")
	}
	if e.panelCancel != nil {
		e.panelCancel()
	}
	ctx, cancel := context.WithCancel(e.ctx)
	e.panelCancel = cancel
	url := make(chan string, 1)
	failed := make(chan error, 1)
	go func() { failed <- panel.Serve(ctx, e.client, func(s string) { url <- s }) }()
	select {
	case s := <-url:
		return s, nil
	case err := <-failed:
		return "", err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
