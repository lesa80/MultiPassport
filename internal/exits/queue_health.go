package exits

import (
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// QueueHealth is transient and shared by the client and proxy listeners.
// The configured order and the list of permitted exits are never changed.
type QueueHealth struct {
	mu    sync.Mutex
	paths map[string]*queuePath
	now   func() time.Time
}
type queueHealthKey struct{}

func (q *QueueHealth) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, queueHealthKey{}, q)
}

const (
	failureWindow = 20 * time.Second
	pauseWindow   = 30 * time.Second
)

type queuePath struct {
	device    string
	index     int
	first     time.Time
	host      string
	monitored bool
	until     time.Time
	epoch     uint64
}
type queueAttempt struct {
	q     *QueueHealth
	path  *queuePath
	id    string
	epoch uint64
}

func (q *QueueHealth) clock() time.Time {
	if q.now != nil {
		return q.now()
	}
	return time.Now()
}

func (q *QueueHealth) begin(id, dev string, links []Link, backup bool) (queueAttempt, bool) {
	if q == nil {
		return queueAttempt{}, false
	}
	index := 0
	for _, l := range links {
		if l.Device == dev {
			index = l.Index
			break
		}
	}
	if index <= 0 {
		return queueAttempt{}, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.paths == nil {
		q.paths = make(map[string]*queuePath)
	}
	p := q.paths[id]
	if p == nil || p.device != dev || p.index != index {
		p = &queuePath{device: dev, index: index}
		q.paths[id] = p
	}
	if !p.until.IsZero() && !q.clock().Before(p.until) {
		p.reset()
	}
	if backup && !p.until.IsZero() {
		return queueAttempt{}, true
	}
	return queueAttempt{q, p, id, p.epoch}, false
}

func (p *queuePath) reset() {
	*p = queuePath{device: p.device, index: p.index, epoch: p.epoch + 1}
}

// An individual destination failure is not an outage. Count only resolver
// timeouts for different names, or an independent failed two-site check.
func (a queueAttempt) observe(ctx context.Context, target string, err error) {
	if a.q == nil || ctx.Err() != nil {
		return
	}
	host, _, e := net.SplitHostPort(target)
	if e != nil || net.ParseIP(host) != nil {
		return
	}
	var timeout *resolverTimeout
	if err != nil && !errors.As(err, &timeout) {
		return
	}
	a.report(strings.ToLower(strings.TrimSuffix(host, ".")), err == nil)
}

func (a queueAttempt) report(host string, ok bool) {
	if a.q == nil {
		return
	}
	a.q.mu.Lock()
	defer a.q.mu.Unlock()
	p := a.path
	if a.q.paths[a.id] != p || p.epoch != a.epoch {
		return
	}
	now := a.q.clock()
	monitor := host == ""
	if ok {
		// Successful resolution alone does not prove HTTPS has recovered.
		if p.monitored && !monitor {
			return
		}
		if !p.until.IsZero() {
			log.Printf("VPN %s · очередь · связь восстановлена", a.id)
		}
		if !p.first.IsZero() || !p.until.IsZero() {
			p.reset()
		}
		return
	}
	if !monitor {
		if now.Before(p.until) {
			return
		}
		if p.first.IsZero() || now.Sub(p.first) > failureWindow {
			p.first, p.host = now, host
			return
		}
		if p.host == host {
			return
		}
	}
	reason := "тайм-аут DNS для разных доменов"
	if monitor {
		reason = "оба контрольных сайта недоступны"
	}
	if !now.Before(p.until) {
		log.Printf("VPN %s · очередь · %s, пауза %s", a.id, reason, pauseWindow)
	}
	p.until = now.Add(pauseWindow)
	p.monitored = monitor
	p.epoch++
}

// Monitor pins a health sample to the verified TUN instance. A stale
// completion cannot put a replacement tunnel with the same name on hold.
func (q *QueueHealth) Monitor(ctx context.Context, c Config, id string) (func(bool), error) {
	all, err := links(ctx)
	if err != nil {
		return nil, err
	}
	devices, _, err := c.resolve(ctx, id, all)
	if err != nil {
		return nil, err
	}
	var ticket queueAttempt
	if len(devices) == 1 {
		ticket, _ = q.begin(id, devices[0], all, false)
	}
	return func(ok bool) { ticket.report("", ok) }, nil
}

func (q *QueueHealth) Paused(states []State) map[string]int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	paused := map[string]int64{}
	for _, s := range states {
		if p := q.paths[s.ID]; p != nil && s.LinkIndex == p.index && q.clock().Before(p.until) {
			paused[s.ID] = p.until.UnixMilli()
		}
	}
	return paused
}
