package device

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"time"
)

type ServerPath struct {
	Address  string `json:"address"`
	External bool   `json:"external"`
}

func savedPaths(dir string) []ServerPath {
	// Reuse the same validation and legacy address fallback as the connector.
	list, _ := sealedAddresses(dir, "")
	paths := []ServerPath{}
	seen := map[string]bool{}
	for _, addr := range list {
		if seen[addr] {
			continue
		}
		seen[addr] = true
		paths = append(paths, ServerPath{addr, ExternalEndpoint(addr)})
	}
	return paths
}

// ProbeNativePaths binds probes to the physical network even with an active TUN.
func ProbeNativePaths(ctx context.Context, root string) map[string]map[string]bool {
	return ProbePaths(ctx, root, nil, networkLookup, func(c *Client) error {
		return prepareRemote(ctx, c)
	})
}

// Probe only saved addresses, using the same credentials and network binding
// as a real session. Never persist advertisements returned by a standby path.
func ProbePaths(ctx context.Context, root string, vault KeyStore, lookup lookupFunc, prepare func(*Client) error) map[string]map[string]bool {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out := map[string]map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	for _, r := range SavedServers(root) {
		if ctx.Err() != nil {
			break
		}
		dir := root
		if r.ID != "original" {
			dir = filepath.Join(catalog(root), r.ID)
		}
		var base Client
		var err error
		if vault == nil {
			base, err = Load(dir)
			base.serverDir = ""
		} else {
			id, e := mobileIdentity(dir, vault)
			if e != nil {
				continue
			}
			base.TLS, err = peerTLS(id, filepath.Join(dir, "server.crt"), false)
		}
		if err != nil {
			continue
		}
		base.Mode = "check"
		values := map[string]bool{}
		out[r.ID] = values
		for _, path := range r.Paths {
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case slots <- struct{}{}:
					defer func() { <-slots }()
				case <-ctx.Done():
					return
				}
				attempt, stop := context.WithTimeout(ctx, 3500*time.Millisecond)
				defer stop()
				targets := []string{path.Address}
				if _, e := netip.ParseAddrPort(path.Address); e != nil {
					targets, _ = resolveHost(attempt, path.Address, lookup, true)
				}
				ok := false
				for _, ep := range targets {
					c := base
					c.Endpoint = ep
					if prepare != nil && prepare(&c) != nil {
						continue
					}
					if _, e := c.Session(attempt); e == nil {
						ok = true
						break
					}
				}
				mu.Lock()
				values[path.Address] = ok
				mu.Unlock()
			}()
		}
	}
	wg.Wait()
	return out
}
