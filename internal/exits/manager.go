package exits

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

type Result struct {
	DNSTimeout  bool     `json:"dnsTimeout,omitempty"`
	Group       string   `json:"group,omitempty"`
	TriedGroups []string `json:"triedGroups,omitempty"`
	ChainID     string   `json:"chain,omitempty"`
	Exit        string   `json:"exit,omitempty"`
	Device      string   `json:"device,omitempty"`
	Local       string   `json:"local,omitempty"`
	Remote      string   `json:"remote,omitempty"`
	Failures    []string `json:"failures,omitempty"`
	Path        []string `json:"path,omitempty"`
}

type dialFunc func(Exit, context.Context, string, string) (net.Conn, error)

func (c Config) Connect(ctx context.Context, via, target string) (net.Conn, Result, error) {
	return c.ConnectQueue(ctx, []string{via}, target)
}

// ConnectQueue uses a single inventory and stops before any application data is sent.
func (c Config) ConnectQueue(ctx context.Context, groups []string, target string) (net.Conn, Result, error) {
	return c.ConnectChecked(ctx, groups, target, nil)
}

// CheckConnection runs before the socket is handed to the relay. A retryable
// failure advances to the next candidate. A cancelled context stops the queue.
type CheckConnection func(net.Conn, Result) error

func (c Config) ConnectChecked(ctx context.Context, groups []string, target string, check CheckConnection) (net.Conn, Result, error) {
	inventory, cancel := context.WithTimeout(ctx, c.Timeout())
	defer cancel()
	all, err := links(inventory)
	if err != nil {
		return nil, Result{}, err
	}
	return c.attemptQueue(ctx, groups, target, all, Exit.dial, check)
}

func (c Config) connect(ctx context.Context, via, target string, all []Link, dial dialFunc) (net.Conn, Result, error) {
	return c.connectQueue(ctx, []string{via}, target, all, dial)
}

func (c Config) connectQueue(ctx context.Context, groups []string, target string, all []Link, dial dialFunc) (net.Conn, Result, error) {
	return c.attemptQueue(ctx, groups, target, all, dial, nil)
}

func (c Config) attemptQueue(ctx context.Context, groups []string, target string, all []Link, dial dialFunc, check CheckConnection) (net.Conn, Result, error) {
	var result Result
	if len(groups) == 0 {
		return nil, result, errors.New("не указана группа")
	}
	if err := c.ValidateFallbacks(groups[0], groups[1:]); err != nil {
		return nil, result, err
	}
	seen := map[string]bool{}
	guard, _ := ctx.Value(queueHealthKey{}).(*QueueHealth)
	for gi, via := range groups {
		if err := ctx.Err(); err != nil {
			return nil, result, err
		}
		order, ok := c.Groups[via]
		if !ok {
			if _, exists := c.Exits[via]; !exists {
				return nil, result, fmt.Errorf("неизвестный выход %q", via)
			}
			order = []string{via}
		}
		if ok {
			result.TriedGroups = append(result.TriedGroups, via)
		}
		start := len(result.Failures)
		failure := func(msg string) {
			if len(groups) > 1 {
				msg = via + ": " + msg
			}
			result.Failures = append(result.Failures, msg)
		}
		for oi, key := range order {
			if seen[key] {
				continue
			}
			seen[key] = true
			if err := ctx.Err(); err != nil {
				return nil, result, err
			}
			id, links := c.target(key, all)
			e := c.Exits[id]
			if !c.chainActive(key, e) {
				continue
			}
			lookup, cancel := context.WithTimeout(ctx, c.Timeout())
			devices, path, err := c.resolve(lookup, id, links)
			cancel()
			if err != nil {
				failure(id + ": " + err.Error())
				continue
			}
			for _, dev := range devices {
				if err := ctx.Err(); err != nil {
					return nil, result, err
				}
				var ticket queueAttempt
				if guard != nil && e.Type == "vpn" && e.HTTPProxy == "" {
					var skip bool
					ticket, skip = guard.begin(id, dev, links, gi+1 < len(groups) || oi+1 < len(order))
					if skip {
						failure(fmt.Sprintf("%s/%s: временная пауза, пробуем следующий маршрут", id, dev))
						continue
					}
				}
				attempt, stop := context.WithTimeout(ctx, c.Timeout())
				// Do not delay a configured fallback. A single VPN with one
				// resolver may use the remaining dial budget to recover.
				if len(groups) == 1 && len(order) == 1 && len(devices) == 1 && e.Type == "vpn" && len(path) > 0 {
					for _, l := range links {
						if l.Device == dev && l.Index > 0 {
							attempt = context.WithValue(attempt, dnsRetryKey{}, dnsRetry{l.Index, func(ctx context.Context) bool { return c.CheckPath(ctx, id, path) == nil }})
							break
						}
					}
				}
				conn, err := dial(e, attempt, dev, target)
				stop()
				if err != nil {
					ticket.observe(ctx, target, err)
					var timeout *resolverTimeout
					result.DNSTimeout = errors.As(err, &timeout)
					failure(fmt.Sprintf("%s/%s: %v", id, dev, err))
					continue
				}
				if len(path) > 0 {
					// The VPN may have changed while DNS or TCP was in progress.
					if err := c.CheckPath(ctx, id, path); err != nil {
						conn.Close()
						failure(id + ": " + err.Error())
						continue
					}
				}
				candidate := result
				candidate.DNSTimeout = false
				if ok {
					candidate.Group = via
				}
				if c.Routing != nil && ok {
					candidate.ChainID = key
				}
				candidate.Exit, candidate.Device, candidate.Path = id, dev, path
				candidate.Local, candidate.Remote = conn.LocalAddr().String(), conn.RemoteAddr().String()
				if check != nil {
					if err := check(conn, candidate); err != nil {
						conn.Close()
						failure(fmt.Sprintf("%s/%s: %v", id, dev, err))
						continue
					}
				}
				ticket.observe(ctx, target, nil)
				return conn, candidate, nil
			}
		}
		if start == len(result.Failures) {
			failure("нет новых активных цепочек")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, result, err
	}
	return nil, result, errors.New(strings.Join(result.Failures, " → "))
}

// Never report the inactive chain as a second attempt through the same tunnel.
func (c Config) chainActive(key string, e Exit) bool {
	if c.Routing == nil || c.Routing.Failover == "" {
		return true
	}
	steps := c.Routing.Chains[key]
	if len(steps) < 2 {
		return true
	}
	parent, _ := physicalStep(steps[len(steps)-2])
	return parent == e.Transport
}
