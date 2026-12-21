package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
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
	Endpoint     string   `json:"endpoint"`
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
func dnsSuffixes(names *packet.Names) []string {
	suffixes := names.Suffixes()
	if !slices.Contains(suffixes, packet.ProbeSuffix) {
		suffixes = append(suffixes, packet.ProbeSuffix)
	}
	return suffixes
}

func preflight(c device.Client, s device.Session, full bool, dir string) (device.Session, plan, error) {
	var p plan
	var err error
	if full && !s.PublicTCP {
		return s, p, errors.New("профиль не разрешает общий TCP")
	}
	if !s.TUNEnabled() {
		return s, p, errors.New("на сервере отключён TUN")
	}
	p.Interface, err = lan(c.Endpoint)
	if err != nil {
		return s, p, err
	}
	p.External = device.ExternalEndpoint(c.Endpoint)
	p.Endpoint = c.Endpoint
	p.Server, _, _ = net.SplitHostPort(c.Endpoint)
	p.Suffixes = dnsSuffixes(packet.NewNames(s, full))
	p.Revision = s.Revision

	if s.Settings != nil {
		p.IPv6 = s.Settings.IPv6
		p.UDP = s.Settings.UDP
		if !full && p.UDP == "all" {
			p.UDP = "rules"
		}
	}
	p.Checks = []string{"Защищённый сеанс с сервером установлен"}
	err = p.setRouting(s, dir)
	return s, p, err
}

// The first plan must describe existing local rules. refreshRules only
// signals transitions that happen after the tunnel has been installed.
func (p *plan) setRouting(s device.Session, dir string) error {
	disabled, err := s.Disabled(dir)
	if err != nil {
		return err
	}
	p.LocalRules = s.HasLocalRules()
	p.GroupRouting = len(disabled) > 0
	return nil
}

// Probe a unique DNS record through the system resolver and send the
// challenge over the actual utun. Only an authenticated handler can answer.
func throughTUN(h *packet.Handler, ctx context.Context) error {
	ticket := h.BeginProbe()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", packet.ProbeName(ticket)+".")
	if err != nil {
		return err
	}
	if len(ips) != 1 || ips[0].Unmap().String() != packet.ProbeAddress {
		return errors.New("DNS macOS не перешёл на TUN")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", packet.ProbeEndpoint)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if _, err = io.WriteString(conn, ticket[:32]); err != nil {
		return err
	}
	var reply [32]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if string(reply[:]) != ticket[32:] {
		return errors.New("не подтверждён сеанс через TUN")
	}
	return nil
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
	before := dnsSuffixes(h.Names)
	if h.Names.Full && s.HasLocalRules() != next.HasLocalRules() {
		h.Emit(map[string]any{"localRules": next.HasLocalRules()})
	}
	h.Names.Replace(next)
	if suffixes := dnsSuffixes(h.Names); !slices.Equal(before, suffixes) {
		h.Emit(map[string]any{"dnsSuffixes": suffixes})
	}
	*s = next
}

func watch(h *packet.Handler, s device.Session, p plan, closed <-chan struct{}) error {
	var health monitor
	// Each capture (including recovery) needs a fresh kernel route check.
	checkRoutes := h.Names.Full && s.HasLocalRules()
	nextDiscovery := time.Now().Add(30 * time.Second)
	for {
		// Bound the entire session refresh and internal tunnel check.
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		iface, err := lan(h.Client.Endpoint)
		if err == nil && iface != p.Interface {
			err = errors.New("изменился интерфейс сервера")
		}
		if err == nil {
			session, e := h.Client.Session(ctx)
			err = e
			if err == nil && !session.TUNEnabled() {
				cancel()
				return errors.New("на сервере отключён TUN")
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
				if s.RulesRevision != session.RulesRevision {
					checkRoutes = h.Names.Full && session.HasLocalRules()
				}
				refreshRules(h, &s, session)
			}
		}
		if err == nil {
			err = throughTUN(h, ctx)
		}
		if err == nil && checkRoutes {
			err = s.CheckLocalRoutes(ctx)
			checkRoutes = err != nil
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
