// Package packet converts raw IP flows to MultiPassport streams on macOS, Android and Windows.
package packet

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"golang.org/x/net/dns/dnsmessage"

	"multipassport.local/v2/internal/device"
)

type Handler struct {
	// Windows scoped mode forwards non-matching names to the physical DNS.
	OtherDNS func([]byte) ([]byte, error)
	probe    probeState
	Flows    device.GroupFlows
	Peer     netip.Addr
	UDP      string
	// Android can change the UDP policy without dropping the TCP stack.
	UDPSession func() (context.Context, device.Session)
	Names      *Names
	Client     device.Client
	Dir        string
	Slots      chan struct{}
	// Optional independent pre-dial limits. Other platforms keep using Slots.
	UDPSlots, DNSStreamSlots, ProbeSlots chan struct{}
	// Admit runs after owner verification. A nil release rejects the flow.
	Admit             func(app string, udp bool) (release func())
	Owner             func(string, string) device.Process
	UDPOwner          func(string, string) device.Process
	SystemDestination func(string, string) bool
	SystemOwner       func(string, string, string) (device.Process, string)
	Emit              func(any)
}

func (h *Handler) Answer(data []byte) ([]byte, error) {
	var q dnsmessage.Message
	if err := q.Unpack(data); err != nil || q.Response || q.OpCode != 0 || len(q.Questions) != 1 {
		return nil, errors.New("unexpected DNS request")
	}
	question := q.Questions[0]
	out := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true}, Questions: q.Questions}
	name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	if reserved(name) && question.Class == dnsmessage.ClassINET {
		if question.Type == dnsmessage.TypeA {
			if !h.probe.resolve(name) {
				out.RCode = dnsmessage.RCodeNameError
			} else {
				out.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: netip.MustParseAddr(ProbeAddress).As4()}}}
			}
		}
	} else if !reserved(name) && !h.Names.Full && h.OtherDNS != nil && !h.Names.Matches(name) && question.Class == dnsmessage.ClassINET {
		return h.OtherDNS(data)
	} else if !h.Names.Allowed(name) || question.Class != dnsmessage.ClassINET {
		out.RCode = dnsmessage.RCodeRefused
	} else if question.Type == dnsmessage.TypeA && h.Client.DNSCache != nil && h.Client.DNSCache.NoA(name, h.Names.Policy(), h.Dir) {
		// NOERROR with an empty answer (NODATA). Keep any existing synthetic
		// address mapping intact for sockets opened before the DNS reply.
	} else if question.Type == dnsmessage.TypeA || question.Type == dnsmessage.TypeAAAA && h.Names.ipv6 {
		ip, ok := h.Names.Assign(name)
		if !ok {
			out.RCode = dnsmessage.RCodeServerFailure
		} else if question.Type == dnsmessage.TypeAAAA {
			out.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AAAAResource{AAAA: virtual6(ip).As16()}}}
		} else {
			out.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AResource{A: ip.As4()}}}
		}
	}
	return out.Pack()
}
func (h *Handler) HandleUDP(c adapter.UDPConn) {
	go func() {
		defer c.Close()
		if !h.dnsAddress(c.LocalAddr().String()) {
			h.acceptUDP(c)
			return
		}
		data := make([]byte, 4096)
		for {
			c.SetDeadline(time.Now().Add(2 * time.Second))
			n, err := c.Read(data)
			if err != nil {
				return
			}
			reply, err := h.Answer(data[:n])
			if err != nil {
				return
			}
			if _, err = c.Write(reply); err != nil {
				return
			}
		}
	}()
}
func (h *Handler) acceptUDP(c net.Conn) {
	ctx, policy, mode := context.Background(), h.Names.Policy(), h.UDP
	if h.UDPSession != nil {
		ctx, policy = h.UDPSession()
		if policy.Settings == nil || ctx.Err() != nil {
			return
		}
		mode = policy.Settings.UDP
	}
	if mode != "rules" && mode != "all" {
		return
	}
	slots := h.Slots
	if h.UDPSlots != nil {
		slots = h.UDPSlots
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		return
	}
	dst := c.LocalAddr().String()
	target, ok := h.Names.Destination(dst)
	if !ok {
		return
	}
	if mode == "rules" {
		host, _, _ := net.SplitHostPort(target)
		if !h.Names.Matches(host) {
			return
		}
	}
	lookup := h.UDPOwner
	if lookup == nil {
		lookup = device.UDPOwner
	}
	owner := lookup(c.RemoteAddr().String(), dst)
	app := owner.Name
	if app == "" {
		h.Emit(map[string]string{"error": "Владелец UDP не определён", "target": target})
		return
	}
	network := "udp4"
	if strings.HasPrefix(dst, "[") {
		network = "udp6"
	}
	if h.UDPSession != nil {
		if !allowedDatagram(policy, target, network, owner) {
			return
		}
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
	}
	if h.Admit != nil {
		release := h.Admit(app, true)
		if release == nil {
			return
		}
		defer release()
	}
	flow, d, err := h.Flows.Open(ctx, h.Client.WithIdentity(owner.Identity), policy, target, app, network, c)
	if err != nil {
		h.Emit(map[string]string{"error": err.Error(), "target": target})
		return
	}
	defer flow.Close()
	remote := flow.Remote
	h.Emit(d)
	if d.Exit == "local" {
		device.RelayLocalPackets(remote, c)
	} else {
		device.RelayPackets(remote, remote, c, nil)
	}
}

// Match the entire grant before dialing, including local routes. A hostname
// with only a TCP grant is not permission to send UDP to the same host.
func allowedDatagram(s device.Session, target, network string, owner device.Process) bool {
	index, protected := device.SelectRule(s.Targets, func(t device.Target) device.Target { return t }, target, owner.Name, network, owner.Identity)
	if protected {
		return index >= 0
	}
	return device.PublicAllowed(target, network, s.PublicTCP, s.Settings)
}
func (h *Handler) HandleTCP(c adapter.TCPConn) { go h.accept(c) }
func (h *Handler) accept(c net.Conn) {
	defer c.Close()
	dst := c.LocalAddr().String()
	dns := h.dnsAddress(dst)
	slots := h.Slots
	switch {
	case dns && h.DNSStreamSlots != nil:
		slots = h.DNSStreamSlots
	case dst == ProbeEndpoint && h.ProbeSlots != nil:
		slots = h.ProbeSlots
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		return
	}
	if dns {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var size uint16
		if binary.Read(c, binary.BigEndian, &size) != nil || size > 4096 {
			return
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		reply, err := h.Answer(b)
		if err != nil {
			return
		}
		binary.Write(c, binary.BigEndian, uint16(len(reply)))
		c.Write(reply)
		return
	}
	if dst == ProbeEndpoint {
		h.serveProbe(c)
		return
	}
	target, ok := h.Names.Destination(dst)
	if !ok {
		return
	}
	src := c.RemoteAddr().String()
	owner := h.Owner(src, dst)
	app := owner.Name
	reader := io.Reader(c)
	knownOwner := app != ""
	if app == "" && h.SystemDestination != nil && h.SystemDestination(target, dst) {
		// Only the TUN may carry system HTTPS. Require both a matching
		// DNS mapping and TLS server name before using the ordinary rules.
		sni, replay := InspectHello(c)
		reason := "hello"
		if sni != "" && net.JoinHostPort(sni, "443") == target {
			owner, reason = h.SystemOwner(src, dst, sni)
			app = owner.Name
			reader = replay
		}
		if app == "" {
			h.Emit(map[string]string{"error": "Не удалось подтвердить системное HTTPS-соединение", "systemCheck": reason, "target": target})
			return
		}
	}
	if app == "" {
		h.Emit(map[string]string{"error": "Владелец сокета не определён", "target": target})
		return
	}
	if h.Admit != nil {
		release := h.Admit(app, false)
		if release == nil {
			return
		}
		defer release()
	}
	if knownOwner && target == dst && strings.HasSuffix(target, ":443") && !h.Names.Matches(strings.TrimSuffix(target, ":443")) {
		var sni string
		sni, reader = InspectHello(c)
		if h.Names.Matches(sni) {
			target = net.JoinHostPort(sni, "443")
		}
	}
	network := "tcp4"
	if strings.HasPrefix(dst, "[") {
		network = "tcp6"
	}
	flow, d, err := h.Flows.Open(context.Background(), h.Client.WithIdentity(owner.Identity), h.Names.Policy(), target, app, network, c)
	if err != nil {
		h.Emit(map[string]string{"error": err.Error(), "flow": d.Flow, "app": app, "target": d.Target})
		return
	}
	defer flow.Close()
	h.Emit(d)
	device.Relay(c, reader, flow.Remote)
}

func (h *Handler) dnsAddress(dest string) bool {
	hp, err := netip.ParseAddrPort(dest)
	return err == nil && hp.Port() == 53 && (hp.Addr() == h.Peer || h.Names.Full && !h.Names.Pool.Contains(hp.Addr()) && !device.Virtual6.Contains(hp.Addr()))
}
