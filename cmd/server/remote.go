package main

import (
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"multipassport.local/v2/internal/device"
)

func externalSource(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && device.ExternalIPv4(addr)
}

func (r registration) accepts(ip string) bool {
	return !r.ExternalOnly && sourceAllowed(r.Source, ip) || r.External && externalSource(ip)
}

// Existing clients may have remote access configured locally. Never turn
// those legacy local invitations into Internet enrollment implicitly.
func (r registration) canPair(ip string) bool {
	return r.accepts(ip) && (!externalSource(ip) || r.ExternalAddress != "")
}

func (r registration) invitationTargets() ([]string, error) {
	var targets []string
	if !r.ExternalOnly {
		targets = append(targets, r.Listen)
	} else if !r.External || r.ExternalAddress == "" || r.Source != "" {
		return nil, errors.New("для внешнего доступа укажите публичный IPv4 и порт, без ограничения по локальному IP")
	}
	if r.ExternalAddress != "" {
		ep, err := netip.ParseAddrPort(r.ExternalAddress)
		if !r.External || err != nil || !device.ExternalIPv4(ep.Addr()) || ep.Port() < 1024 || ep.String() != r.ExternalAddress {
			return nil, errors.New("укажите внешний IPv4 и порт от 1024 до 65535")
		}
		targets = append(targets, r.ExternalAddress)
	}
	return targets, nil
}

// Account for unsuccessful TLS handshakes as well as rejected client requests.
// Only a verified registration can release a slot without counting a failure.
type loginWindow struct {
	until             time.Time
	failures, pending int
}
type loginLimiter struct {
	sync.Mutex
	windows map[string]*loginWindow
}

func (l *loginLimiter) reserve(ip string, now time.Time) (*loginWindow, bool) {
	l.Lock()
	defer l.Unlock()
	if l.windows == nil {
		l.windows = make(map[string]*loginWindow)
	}
	if len(l.windows) >= 2048 && l.windows[ip] == nil {
		for k, w := range l.windows {
			if !now.Before(w.until) && w.pending == 0 {
				delete(l.windows, k)
			}
		}
		if len(l.windows) >= 2048 {
			return nil, false
		}
	}
	w := l.windows[ip]
	if w == nil {
		w = &loginWindow{}
		l.windows[ip] = w
	}
	if !now.Before(w.until) {
		w.until = now.Add(time.Minute)
		w.failures = 0
	}
	if w.failures >= 8 || w.pending >= 64 {
		return nil, false
	}
	w.pending++
	return w, true
}

type remoteListener struct {
	net.Listener
	limiter loginLimiter
}
type remoteConn struct {
	net.Conn
	ip      string
	limiter *loginLimiter
	window  *loginWindow
	once    sync.Once
}

func (l *remoteListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if sourceAllowed("", ip) {
			return conn, nil
		}
		if externalSource(ip) {
			if w, ok := l.limiter.reserve(ip, time.Now()); ok {
				return &remoteConn{Conn: conn, ip: ip, limiter: &l.limiter, window: w}, nil
			}
		}
		conn.Close()
	}
}

func (c *remoteConn) finish(ok bool) {
	c.once.Do(func() {
		c.limiter.Lock()
		c.window.pending--
		if !ok {
			c.window.failures++
		}
		blocked := !ok && c.window.failures == 8
		c.limiter.Unlock()
		if blocked {
			log.Printf("Много отказов mTLS от %s, вход временно ограничен", c.ip)
		}
	})
}

func (c *remoteConn) Close() error {
	c.finish(false)
	return c.Conn.Close()
}

func authenticated(conn net.Conn) {
	if tc, ok := conn.(*tls.Conn); ok {
		if remote, ok := tc.NetConn().(*remoteConn); ok {
			remote.finish(true)
		}
	}
}
