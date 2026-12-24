package main

import (
	"context"
	"log"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"multipassport.local/v2/internal/exits"
)

// Check an exit once per interval for all streams that existed before the
// snapshot. Do not affect a fresh connection made during a route change.
type pathGuard struct {
	viewers atomic.Int32
	last    atomic.Pointer[linkSnapshot]
	mu      sync.Mutex
	active  map[net.Conn]exits.Result
}

type linkSnapshot struct {
	at    time.Time
	items []exits.State
}

func (g *pathGuard) watch(conn net.Conn, result exits.Result) func() {
	g.mu.Lock()
	g.active[conn] = result
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		delete(g.active, conn)
		g.mu.Unlock()
	}
}

func (g *pathGuard) run(ctx context.Context, current func() exits.Config) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			g.mu.Lock()
			snapshot := maps.Clone(g.active)
			g.mu.Unlock()
			last := g.last.Load()
			if len(snapshot) == 0 && (g.viewers.Load() == 0 || last != nil && time.Since(last.at) < 10*time.Second) {
				continue
			}
			c := current()
			check, cancel := context.WithTimeout(ctx, c.Timeout())
			states, err := c.Inventory(check)
			cancel()
			if err == nil {
				g.last.Store(&linkSnapshot{time.Now(), states})
			}
			valid := map[string][]string{}
			if err == nil {
				for _, s := range states {
					if s.Error == "" {
						valid[s.ID] = s.Path
					}
				}
			}
			for conn, result := range snapshot {
				if !slices.Equal(result.Path, valid[result.Exit]) {
					log.Printf("выход=%s изменился транспорт, закрываю поток %s", result.Exit, result.Remote)
					conn.Close()
				}
			}
		}
	}
}
