package device

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A pairing always keeps its original endpoint. "servers" overrides only
// discovery and cannot replace the certificates or the TLS server name.
func addresses(raw, defaultPort string) ([]string, error) {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.Contains(line, ":") {
			line = net.JoinHostPort(line, defaultPort)
		}
		addr, err := Address(line)
		if err != nil {
			return nil, err
		}
		host, port, _ := net.SplitHostPort(addr)
		n, _ := strconv.Atoi(port)
		if n < 1024 {
			return nil, errors.New("нужен порт от 1024 до 65535")
		}
		if ip, e := netip.ParseAddr(host); e == nil {
			if !ip.IsPrivate() && !ExternalIPv4(ip) {
				return nil, errors.New("недопустимый адрес сервера IPv4")
			}
		} else if strings.Trim(host, "0123456789.") == "" {
			return nil, errors.New("неверный адрес сервера")
		}
		out = append(out, addr)
	}
	if len(out) == 0 || len(out) > 4 {
		return nil, errors.New("укажите от одного до четырёх адресов сервера")
	}
	return out, nil
}

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)

// Legacy local invitations may only resolve to private addresses.
func resolve(ctx context.Context, addr string, lookup lookupFunc) ([]string, error) {
	return resolveHost(ctx, addr, lookup, false)
}

func resolveHost(ctx context.Context, addr string, lookup lookupFunc, remote bool) ([]string, error) {
	host, port, _ := net.SplitHostPort(addr)
	ips, err := lookup(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	var result []string
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() && (ip.IsPrivate() || remote && !strings.HasSuffix(host, ".local") && ExternalIPv4(ip)) {
			result = append(result, net.JoinHostPort(ip.String(), port))
		}
	}
	if len(result) == 0 {
		return nil, errors.New("нет подходящего IPv4 сервера")
	}
	return result, nil
}

// Resolve concurrently to bound the delay from unavailable mDNS when travelling.
// Within each class keep the user's order, even when DNS replies out of order.
func candidates(ctx context.Context, names []string, lookup lookupFunc) ([]string, []error) {
	type answer struct {
		index     int
		endpoints []string
		err       error
	}
	ch := make(chan answer, len(names))
	for i, name := range names {
		go func() {
			attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			eps, err := resolveHost(attempt, name, lookup, true)
			ch <- answer{i, eps, err}
		}()
	}
	var failures []error
	results := make([][]string, len(names))
	for range names {
		a := <-ch
		if a.err != nil {
			failures = append(failures, fmt.Errorf("%s · %w", names[a.index], a.err))
		}
		results[a.index] = a.endpoints
	}
	var local, remote []string
	seen := map[string]bool{}
	for _, eps := range results {
		for _, ep := range eps {
			if seen[ep] {
				continue
			}
			seen[ep] = true
			if ExternalEndpoint(ep) {
				remote = append(remote, ep)
			} else {
				local = append(local, ep)
			}
		}
	}
	return append(local, remote...), failures
}

// Resolve before installing any TUN routes. Keep the exact verified address
// for the lifetime of the capture, including its physical interface binding.
func Connect(ctx context.Context, dir, mode string, prepare func(*Client) error, override *string) (Client, Session, error) {
	base, err := Load(dir)
	if err != nil {
		return Client{}, Session{}, err
	}
	base.Mode = mode
	path := filepath.Join(dir, "servers")
	raw := base.Endpoint
	if info := serverInfo(dir); len(info.Addresses) > 0 {
		raw = strings.Join(info.Addresses, "\n")
	} else if override != nil {
		raw = *override
	} else if data, e := os.ReadFile(path); e == nil {
		raw = string(data)
	} else if !os.IsNotExist(e) {
		return Client{}, Session{}, e
	}
	_, port, _ := net.SplitHostPort(base.Endpoint)
	list, err := addresses(raw, port)
	if err != nil {
		return Client{}, Session{}, err
	}
	return tryServers(ctx, base, list, prepare, func() error {
		if override == nil {
			return nil
		}
		return saveServers(path, strings.Join(list, "\n")+"\n")
	})
}

// ProbeAddress never changes the saved list, even if the test succeeds.
func ProbeAddress(ctx context.Context, dir, raw string) (Client, Session, error) {
	base, err := Load(dir)
	if err != nil {
		return Client{}, Session{}, err
	}
	_, port, _ := net.SplitHostPort(base.Endpoint)
	list, err := addresses(raw, port)
	if err != nil || len(list) != 1 {
		return Client{}, Session{}, errors.New("укажите один адрес сервера")
	}
	return tryServers(ctx, base, list, nil, nil)
}

func tryServers(ctx context.Context, base Client, list []string, prepare func(*Client) error, save func() error) (Client, Session, error) {
	return tryResolved(ctx, base, list, prepare, save, networkLookup)
}

func ConnectSealed(ctx context.Context, dir, extra string, vault KeyStore, lookup func(context.Context, string, string) ([]netip.Addr, error), prepare func(*Client) error) (Client, Session, error) {
	id, e := mobileIdentity(dir, vault)
	if e != nil {
		return Client{}, Session{}, e
	}
	cfg, e := peerTLS(id, filepath.Join(dir, "server.crt"), false)
	if e != nil {
		return Client{}, Session{}, e
	}
	list, e := sealedAddresses(dir, extra)
	if e != nil {
		return Client{}, Session{}, e
	}
	return tryResolved(ctx, Client{serverDir: dir, Mode: "full", TLS: cfg}, list, prepare, nil, lookup)
}

func sealedAddresses(dir, extra string) ([]string, error) {
	if info := serverInfo(dir); len(info.Addresses) > 0 {
		return invitationTargets(strings.Join(info.Addresses, "\n"))
	}
	raw, e := os.ReadFile(filepath.Join(dir, "endpoint"))
	if e != nil {
		return nil, e
	}
	if saved, err := os.ReadFile(filepath.Join(dir, "servers")); err == nil {
		raw = saved
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(strings.SplitN(string(raw), "\n", 2)[0])
	return addresses(string(raw)+"\n"+extra, port)
}

// LocalSession checks only configured LAN candidates using the same physical
// binding and pinned TLS identity. Discovery cannot change the active client.
func (c Client) LocalSession(ctx context.Context, dir, extra string, lookup lookupFunc) (Session, error) {
	list, err := sealedAddresses(dir, extra)
	if err != nil {
		return Session{}, err
	}
	eps, _ := candidates(ctx, list, lookup)
	for _, ep := range eps {
		if ExternalEndpoint(ep) || ctx.Err() != nil {
			break
		}
		c.Endpoint = ep
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		s, err := c.Session(attempt)
		cancel()
		if err == nil {
			return s, nil
		}
	}
	return Session{}, errors.New("локальный сервер недоступен")
}

func tryResolved(ctx context.Context, base Client, list []string, prepare func(*Client) error, save func() error, lookup lookupFunc) (Client, Session, error) {
	ctx, cancelAll := context.WithTimeout(ctx, 17*time.Second)
	defer cancelAll()
	eps, failures := candidates(ctx, list, lookup)
	for _, ep := range eps {
		c := base
		c.Endpoint = ep
		if prepare == nil && ExternalEndpoint(ep) {
			if err := prepareRemote(ctx, &c); err != nil {
				failures = append(failures, err)
				continue
			}
		} else if prepare != nil {
			if err := prepare(&c); err != nil {
				failures = append(failures, fmt.Errorf("%s · %w", ep, err))
				continue
			}
		}
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		session, err := c.Session(attempt)
		cancel()
		if err == nil {
			if save != nil {
				if err = save(); err != nil {
					return Client{}, Session{}, err
				}
			}
			return c, session, nil
		}
		failures = append(failures, fmt.Errorf("%s · %w", ep, err))
		if ctx.Err() != nil {
			break
		}
	}
	return Client{}, Session{}, errors.Join(failures...)
}

func saveServers(path, raw string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".servers-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(raw)
	closed := f.Close()
	if err != nil {
		return err
	}
	if closed != nil {
		return closed
	}
	return os.Rename(f.Name(), path)
}
