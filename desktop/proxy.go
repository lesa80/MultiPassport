package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"

	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"multipassport.local/v2/internal/device"
)

type upstream struct {
	c device.Client
	s device.Session
}

func connect(ctx context.Context, dir string, v device.KeyStore, lookup func(context.Context, string, string) ([]netip.Addr, error), underlay bool) (*upstream, error) {
	c, s, err := device.ConnectSealed(ctx, dir, "", v, lookup, func(c *device.Client) error {
		c.Mode = "proxy"
		if underlay && prepareClient != nil {
			return prepareClient(c)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	m, e := plan(s)
	if e != nil {
		return nil, e
	}
	if !underlay && prepareClient != nil {
		if e := prepareClient(&c); e != nil {
			return nil, e
		}
		// A proxy-only profile keeps the existing Windows default route.
		if m.scope == "proxy" {
			c.Prepare = nil
		}
	}
	c.Mode = m.scope
	return &upstream{c, s}, nil
}

type proxy struct {
	traffic byteCounters
	direct  device.DirectTraffic
	budget  *flowBudget
	tun     *tunnel
	mode    mode
	dir     string
	ctx     context.Context
	addr    netip.AddrPort
	current atomic.Pointer[upstream]
	flows   device.GroupFlows
	slots   chan struct{}
	owner   func(netip.AddrPort, netip.AddrPort) string
}

// One loopback address for applications that keep the proxy in their settings.
// The port belongs to the Windows app, independent of the selected server.
func loadPort(root string) int {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(root), "proxy-port"))
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(string(raw), 10, 16)
	if err != nil || n < 1024 {
		return 0
	}
	return int(n)
}

func rememberPort(root string, port int) error {
	return os.WriteFile(filepath.Join(filepath.Dir(root), "proxy-port"), []byte(strconv.Itoa(port)), 0600)
}

func (b *flowBudget) listenPreferred(ctx context.Context, dir string, u *upstream, who func(netip.AddrPort, netip.AddrPort) string, port int) (*proxy, error) {
	p, err := b.listen(ctx, dir, u, who, port)
	if err != nil && port != 0 && ctx.Err() == nil {
		return b.listen(ctx, dir, u, who, 0)
	}
	return p, err
}

func (b *flowBudget) listen(ctx context.Context, dir string, u *upstream, who func(netip.AddrPort, netip.AddrPort) string, port int) (*proxy, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return nil, err
	}
	p := &proxy{budget: b, ctx: ctx, dir: dir, addr: ln.Addr().(*net.TCPAddr).AddrPort(), owner: who, slots: make(chan struct{}, 64)}
	p.flows.Dir = dir
	p.flows.TrackDirect(&p.direct)
	p.current.Store(u)
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096, BaseContext: func(net.Listener) context.Context { return ctx }}
	context.AfterFunc(ctx, func() { srv.Close() })
	go func() { _ = srv.Serve(ln) }()
	return p, nil
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.RequestURI != r.Host || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "HTTPS CONNECT only", http.StatusBadRequest)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "Busy", 429)
		return
	}
	from, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !from.Addr().IsLoopback() {
		http.Error(w, "Forbidden", 403)
		return
	}
	name := p.owner(from, p.addr)
	if name == "" {
		http.Error(w, "Forbidden", 403)
		return
	}
	u := p.current.Load()
	if u == nil || p.ctx.Err() != nil {
		http.Error(w, "Disconnected", 503)
		return
	}
	release := p.budget.acquire(name, false, true)
	if release == nil {
		http.Error(w, "Busy", http.StatusTooManyRequests)
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	f, _, err := p.flows.Open(ctx, u.c, u.s, r.Host, name, "tcp4", nil)
	if err != nil {
		http.Error(w, "Route unavailable", 502)
		return
	}
	defer f.Close()
	local, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer local.Close()
	if !f.Attach(local) {
		return
	}
	// Server.Close cannot close a hijacked CONNECT stream.
	stop := context.AfterFunc(p.ctx, func() { local.Close(); f.Remote.Close() })
	defer stop()
	if _, err = io.WriteString(local, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	device.Relay(local, rw.Reader, &meteredRemote{f.Remote, &p.traffic})
}
