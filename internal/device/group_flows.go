package device

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// GroupFlows belongs to one capture worker or loopback listener. The mutex
// orders registration, the end of a dial and preference changes. Never hold
// it across network I/O, including Close on TLS connections.
type GroupFlows struct {
	reports localReports
	Dir     string
	mu      sync.Mutex
	active  map[*GroupFlow]struct{}
}

type GroupFlow struct {
	owner   *GroupFlows
	binding string
	start   groupSelection
	groups  []string
	shared  bool
	cancel  context.CancelFunc
	peer    net.Conn
	Remote  net.Conn
}

func (f *GroupFlow) stale(now groupSelection) bool {
	if f.shared && (f.start.QueueChange != now.QueueChange || !slices.Equal(f.start.Queue, now.Queue) || (f.start.Queue == nil) != (now.Queue == nil)) {
		return true
	}
	for _, id := range f.groups {
		if f.start.Changes[id] != now.Changes[id] || slices.Contains(f.start.Disabled, id) != slices.Contains(now.Disabled, id) {
			return true
		}
	}
	return false
}

func (r *GroupFlows) Open(ctx context.Context, c Client, s Session, raw, app, network string, peer net.Conn) (*GroupFlow, Decision, error) {
	// A pinned route never depends on the user queue or its file.
	if target, err := Address(raw); err == nil && ValidNetwork(network) {
		t, _ := s.localRule(target, app, network, nil, c.identity)
		if t.DirectStep != nil {
			d := Decision{Target: target, App: app, Network: network, Revision: s.Revision}
			conn, d, e := c.openMixed(ctx, s, t, d, target, &r.reports)
			return &GroupFlow{Remote: conn}, d, e
		}
		if t.LocalInterface != "" {
			conn, d, e := c.openSelected(ctx, s, groupSelection{}, target, app, network)
			conn = r.reports.track(c, d, conn, e)
			return &GroupFlow{Remote: conn}, d, e
		}
	}
	if r.Dir == "" || len(s.Groups) == 0 {
		conn, d, err := c.openSelected(ctx, s, groupSelection{}, raw, app, network)
		return &GroupFlow{Remote: conn}, d, err
	}
	choices, err := readSelections(r.Dir)
	if err != nil {
		return nil, Decision{Target: raw, App: app}, err
	}
	start := choices[s.Revision]
	off := s.disabled(start)
	target, _ := Address(raw)
	match, _ := s.localRule(target, app, network, off, c.identity)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f := &GroupFlow{owner: r, binding: s.Revision, start: start, cancel: cancel, peer: peer}
	if match.Primary != "" {
		f.groups = []string{match.Primary}
	} else if match.LocalInterface == "" && s.hasQueue() {
		f.shared = true
		f.groups = s.order(start)
	}
	r.mu.Lock()
	if r.active == nil {
		r.active = make(map[*GroupFlow]struct{})
		go r.watch()
	}
	r.active[f] = struct{}{}
	r.mu.Unlock()

	conn, d, err := c.openSelected(ctx, s, start, raw, app, network)
	r.mu.Lock()
	_, live := r.active[f]
	if err == nil && live {
		f.shared = d.Shared
		// The server knows the actual fallback order. With an older
		// server retain the explicit primary matched before dialing.
		if len(d.Groups) > 0 {
			f.groups = d.Groups
		}
		latest, readErr := readSelections(r.Dir)
		if readErr != nil {
			err = readErr
		} else if f.stale(latest[f.binding]) {
			live = false
		}
	}
	if !live || err != nil {
		delete(r.active, f)
		r.mu.Unlock()
		if conn != nil {
			conn.Close()
		}
		if !live {
			err = errors.New("изменился выбор групп")
		}
		return nil, d, err
	}
	f.Remote = conn
	r.mu.Unlock()
	return f, d, nil
}

// CONNECT can hand over its client socket only after a successful dial.
func (f *GroupFlow) Attach(peer net.Conn) bool {
	if f.owner == nil {
		return true
	}
	f.owner.mu.Lock()
	defer f.owner.mu.Unlock()
	_, live := f.owner.active[f]
	if live {
		f.peer = peer
	}
	return live
}

func (f *GroupFlow) Close() {
	if f.owner != nil {
		f.owner.mu.Lock()
		delete(f.owner.active, f)
		f.owner.mu.Unlock()
	}
	f.Remote.Close()
}

func (r *GroupFlows) watch() {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	path := filepath.Join(r.Dir, "group-switches.json")
	var last os.FileInfo
	initialized := false
	for range tick.C {
		r.mu.Lock()
		if len(r.active) == 0 {
			r.active = nil
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
		info, err := os.Stat(path)
		missing := errors.Is(err, os.ErrNotExist)
		if err != nil && !missing {
			continue
		}
		if initialized && missing && last == nil {
			continue
		}
		if info != nil && last != nil && os.SameFile(info, last) && info.ModTime().Equal(last.ModTime()) {
			continue
		}
		if r.refresh() {
			last = info
			initialized = true
		}
	}
}

func (r *GroupFlows) refresh() bool {
	r.mu.Lock()
	current, err := readSelections(r.Dir)
	if err != nil {
		r.mu.Unlock()
		return false
	}
	var expired []*GroupFlow
	for f := range r.active {
		if f.stale(current[f.binding]) {
			delete(r.active, f)
			expired = append(expired, f)
		}
	}
	r.mu.Unlock()
	for _, f := range expired {
		f.cancel()
		if f.peer != nil {
			f.peer.Close()
		}
		if f.Remote != nil {
			go f.Remote.Close()
		}
	}
	return true
}
