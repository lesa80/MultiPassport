package main

import (
	"context"
	"errors"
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

func connect(ctx context.Context, dir string, v device.KeyStore) (*upstream, error) {
	c, s, err := device.ConnectSealed(ctx, dir, "", v, net.DefaultResolver.LookupNetIP, func(c *device.Client) error { c.Mode = "proxy"; return nil })
	if err != nil {
		return nil, err
	}
	if s.Settings != nil && !s.Settings.Proxy {
		return nil, errors.New("локальный прокси выключен в настройках устройства на сервере")
	}
	return &upstream{c, s}, nil
}

type proxy struct {
	ctx     context.Context
	addr    netip.AddrPort
	current atomic.Pointer[upstream]
	flows   device.GroupFlows
	slots   chan struct{}
	owner   func(netip.AddrPort, netip.AddrPort) string
}

func listen(ctx context.Context, dir string, u *upstream, who func(netip.AddrPort, netip.AddrPort) string, port int) (*proxy, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return nil, err
	}
	p := &proxy{ctx: ctx, addr: ln.Addr().(*net.TCPAddr).AddrPort(), owner: who, slots: make(chan struct{}, 64)}
	p.flows.Dir = dir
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
	device.Relay(local, rw.Reader, f.Remote)
}

func (p *proxy) report(ctx context.Context, u *upstream, started int64, state string) {
	req, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	_, _ = u.c.Report(req, device.Runtime{Scope: "proxy", Build: "Windows Preview 1", State: state, Remote: device.ExternalEndpoint(u.c.Endpoint), ProxyPort: p.addr.Port(), Started: started})
}
