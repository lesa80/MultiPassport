package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/macclient/capture/packet"
)

type plan struct {
	LocalRules   bool     `json:"localRules,omitempty"`
	GroupRouting bool     `json:"groupRouting,omitempty"`
	UDP          string   `json:"udp"`
	IPv6         bool     `json:"ipv6"`
	Server       string   `json:"server"`
	External     bool     `json:"external"`
	Interface    string   `json:"interface"`
	Revision     string   `json:"revision"`
	Suffixes     []string `json:"suffixes"`
	Checks       []string `json:"checks"`
}

// Keep the transport outside the overlay even if another VPN changes the
// preferred default. Use the physical default for a routed public endpoint.
func lan(server string) (string, error) {
	endpoint, err := netip.ParseAddrPort(server)
	if err != nil {
		return "", err
	}
	if device.ExternalIPv4(endpoint.Addr()) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		nic, err := device.PhysicalDefault(ctx)
		if err != nil {
			return "", err
		}
		return nic.Name, nil
	}
	var found string
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, nic := range ifaces {
		if nic.Flags&net.FlagUp == 0 || !strings.HasPrefix(nic.Name, "en") {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			return "", err
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() || p.Bits() <= 1 || !p.Contains(endpoint.Addr()) {
				continue
			}
			if p.Addr() == endpoint.Addr() || found != "" && found != nic.Name {
				return "", errors.New("неоднозначный интерфейс до сервера")
			}
			found = nic.Name
		}
	}
	if found == "" {
		return "", errors.New("Сервер должен быть в локальной сети Mac")
	}
	return found, nil
}
func verifyHTTPS(ctx context.Context, conn net.Conn, target string) error {
	defer conn.Close()
	host, _, _ := net.SplitHostPort(target)
	if t, ok := ctx.Deadline(); ok {
		conn.SetDeadline(t)
	}
	secure := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	return secure.HandshakeContext(ctx)
}
func probe(ctx context.Context, c device.Client, s device.Session, dir, t string) (device.Decision, error) {
	conn, d, err := c.OpenSelected(ctx, s, dir, t, "mpcapture", "tcp4")
	if err == nil {
		err = verifyHTTPS(ctx, conn, t)
	}
	return d, err
}
func preflight(c device.Client, s device.Session, full bool, dir string) (device.Session, plan, error) {
	var p plan
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var err error
	if full && !s.PublicTCP {
		return s, p, errors.New("профиль не разрешает общий TCP")
	}
	if len(s.Checks) == 0 || len(s.Checks) > 8 {
		return s, p, errors.New("в профиле нет корректного списка контрольных адресов")
	}
	p.Interface, err = lan(c.Endpoint)
	if err != nil {
		return s, p, err
	}
	p.External = device.ExternalEndpoint(c.Endpoint)
	p.Server, _, _ = net.SplitHostPort(c.Endpoint)
	p.Suffixes = packet.NewNames(s, full).Suffixes()
	p.Revision = s.Revision

	if s.Settings != nil {
		p.IPv6 = s.Settings.IPv6
		p.UDP = s.Settings.UDP
		if !full && p.UDP == "all" {
			p.UDP = "rules"
		}
	}
	type result struct {
		desc string
		err  error
	}
	scoped, check, err := s.HealthCheck(dir)
	if err != nil {
		return s, p, err
	}
	p.GroupRouting = scoped
	p.LocalRules = s.HasLocalRules()
	ch := make(chan result, len(s.Checks))
	for _, addr := range s.Checks {
		go func() {
			if !check(addr) {
				ch <- result{desc: addr + " → пропущено по настройкам групп"}
				return
			}
			d, err := probe(ctx, c, s, dir, addr)
			ch <- result{fmt.Sprintf("%s → %s (%s)", addr, d.Exit, d.Interface), err}
		}()
	}
	for range s.Checks {
		r := <-ch
		if r.err != nil {
			return s, p, fmt.Errorf("%s · %w", r.desc, r.err)
		}
		p.Checks = append(p.Checks, r.desc)
	}
	sort.Strings(p.Checks)
	return s, p, nil
}

// A heartbeat must prove the actual DNS → utun → Go → server → TLS path.
// Check the system mapping on every heartbeat. Otherwise a successful TCP
// probe to the synthetic address could erase a persistent DNS failure.
func throughTUN(h *packet.Handler, ctx context.Context, target string) error {
	name, port, _ := net.SplitHostPort(target)
	ip, ok := h.Names.Assign(name)
	if !ok {
		return errors.New("нет контрольного имени в карте")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name+".")
	if err != nil {
		return err
	}
	if len(ips) != 1 || ips[0].Unmap() != ip {
		return fmt.Errorf("DNS macOS для %s не перешёл на TUN", name)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
	if err != nil {
		return err
	}
	return verifyHTTPS(ctx, conn, target)
}

type monitor struct{ bad int }

func (m *monitor) update(err error) bool {
	if err == nil {
		m.bad = 0
	} else {
		m.bad++
	}
	return m.bad >= 2
}
func refreshRules(h *packet.Handler, s *device.Session, next device.Session) {
	if next.RulesRevision == s.RulesRevision {
		return
	}
	before := h.Names.Suffixes()
	if h.Names.Full && s.HasLocalRules() != next.HasLocalRules() {
		h.Emit(map[string]any{"localRules": next.HasLocalRules()})
	}
	h.Names.Replace(next)
	if suffixes := h.Names.Suffixes(); !slices.Equal(before, suffixes) {
		h.Emit(map[string]any{"dnsSuffixes": suffixes})
	}
	*s = next
}

func watch(h *packet.Handler, s device.Session, p plan, closed <-chan struct{}) error {
	var health monitor
	nextDiscovery := time.Now().Add(30 * time.Second)
	for {
		// Allow the server time to finish a six-second primary attempt
		// and establish TLS on the fallback before counting a failure.
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		iface, err := lan(h.Client.Endpoint)
		if err == nil && iface != p.Interface {
			err = errors.New("изменился интерфейс сервера")
		}
		if err == nil {
			session, e := h.Client.Session(ctx)
			err = e
			if err == nil && len(session.Checks) == 0 {
				cancel()
				return errors.New("на сервере отключены проверки TUN")
			}
			if err == nil && h.Names.Full && !session.PublicTCP {
				cancel()
				return errors.New("публичный TCP отключён на сервере")
			}
			if err == nil && session.Revision != p.Revision {
				cancel()
				return errors.New("привязка устройства изменилась")
			}
			if err == nil {
				refreshRules(h, &s, session)
			}
		}
		if err == nil {
			_, check, e := s.HealthCheck(h.Dir)
			err = e
			if err == nil {
				// A local destination is not a proxy health signal.
				for _, addr := range s.Checks {
					if check(addr) && h.Names.Matches(strings.Split(addr, ":")[0]) {
						err = throughTUN(h, ctx, addr)
						break
					}
				}
			}
		}
		cancel()
		if health.update(err) {
			return fmt.Errorf("две ошибки проверки · %w", err)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "Не прошла проверка", err)
		} else {
			fmt.Println("HEALTHY")
			if p.External && time.Now().After(nextDiscovery) {
				nextDiscovery = time.Now().Add(30 * time.Second)
				if h.Dir != "" {
					// DNS alone cannot cause the current transport to be dropped.
					probe, stop := context.WithTimeout(context.Background(), 7*time.Second)
					next, _, e := device.Connect(probe, h.Dir, "", prepareEndpoint, nil)
					stop()
					if e == nil && next.Endpoint != h.Client.Endpoint {
						h.Emit(map[string]bool{"switchServer": true})
					}
				}
			}
		}
		select {
		case <-closed:
			return errors.New("utun закрыт")
		case <-time.After(5 * time.Second):
		}
	}
}
