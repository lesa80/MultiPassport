package main

import (
	"strings"
	"sync"
)

// One budget per Windows connection, shared by TUN, CONNECT and replacement
// handlers. Count pending dials as well as open streams. The server permits
// 128 per device; leave room for checks and asynchronous connection teardown.
const (
	flowLimit       = 120
	appLimit        = 80
	appUDPLimit     = 64
	appProxyLimit   = 48 // preserve space in the local 64-request listener
	udpLimit        = 88
	tcpLimit        = 112
	smallAppReserve = 16
	smallAppLimit   = 4
)

type flowCount struct {
	total, udp, proxy int
}

type flowBudget struct {
	mu   sync.Mutex
	used flowCount
	apps map[string]flowCount
}

// admitTUN returns nil on overload. Never preempt an established stream or
// queue unbounded packets in memory. Only accept a verified process name.
func (b *flowBudget) admitTUN(app string, udp bool) func() {
	return b.acquire(app, udp, false)
}

func (b *flowBudget) acquire(app string, udp, proxy bool) func() {
	if app == "" {
		return nil
	}
	key := strings.ToLower(app)
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.apps[key]
	if (proxy && a.proxy >= appProxyLimit) || b.used.total >= flowLimit || a.total >= appLimit ||
		(b.used.total >= flowLimit-smallAppReserve && a.total >= smallAppLimit) ||
		(udp && (a.udp >= appUDPLimit || b.used.udp >= udpLimit)) ||
		(!udp && b.used.total-b.used.udp >= tcpLimit) {
		return nil
	}
	if b.apps == nil {
		b.apps = make(map[string]flowCount)
	}
	a.total++
	b.used.total++
	if udp {
		a.udp++
		b.used.udp++
	}
	if proxy {
		a.proxy++
	}
	b.apps[key] = a
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		current := b.apps[key]
		current.total--
		b.used.total--
		if udp {
			current.udp--
			b.used.udp--
		}
		if proxy {
			current.proxy--
		}
		if current.total == 0 {
			delete(b.apps, key)
		} else {
			b.apps[key] = current
		}
	}
}
