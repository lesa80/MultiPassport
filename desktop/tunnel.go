package main

import (
	"context"
	"encoding/binary"
	"errors"
	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
	"io"
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/macclient/capture/packet"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

var prepareClient func(*device.Client) error
var verifyDirect func(context.Context, device.Session) error
var serverLookup = net.DefaultResolver.LookupNetIP
var startAdapter func(context.Context, string, bool) (io.ReadWriteCloser, error)
var tcpIdentity, udpIdentity func(string, string) device.Process
var otherDNS func([]byte) ([]byte, error)

type mode struct {
	scope     string
	v6, proxy bool
}

func plan(s device.Session) (mode, error) {
	if s.Settings == nil {
		return mode{scope: "proxy", proxy: true}, nil
	}
	c := s.Settings
	switch c.Scope {
	case "proxy":
		if c.Proxy {
			return mode{scope: "proxy", proxy: true}, nil
		}
	case "scoped", "full":
		if s.TUNEnabled() && (c.Scope == "scoped" || s.PublicTCP) {
			return mode{c.Scope, c.IPv6, c.Proxy}, nil
		}
	}
	return mode{}, errors.New("Проверьте права устройства на TUN и локальный прокси в веб-панели")
}

// Named pipes are byte streams. One write carries exactly one IP packet.
type packetPipe struct {
	io.ReadWriteCloser
	mu    sync.Mutex
	meter *byteCounters
}

func (p *packetPipe) Read(b []byte) (int, error) {
	var hdr [2]byte
	if _, e := io.ReadFull(p.ReadWriteCloser, hdr[:]); e != nil {
		return 0, e
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 20 || n > len(b) || n > 1500 {
		return 0, errors.New("неверная длина IP-пакета")
	}
	count, err := io.ReadFull(p.ReadWriteCloser, b[:n])
	if p.meter != nil && err == nil {
		p.meter.up.Add(int64(count))
	}
	return count, err
}
func (p *packetPipe) Write(b []byte) (int, error) {
	if len(b) < 20 || len(b) > 1500 {
		return 0, io.ErrShortBuffer
	}
	data := make([]byte, len(b)+2)
	binary.BigEndian.PutUint16(data, uint16(len(b)))
	copy(data[2:], b)
	p.mu.Lock()
	defer p.mu.Unlock()
	n, e := p.ReadWriteCloser.Write(data)
	if e != nil {
		return 0, e
	}
	if n != len(data) {
		return 0, io.ErrShortWrite
	}
	if p.meter != nil {
		p.meter.down.Add(int64(len(b)))
	}
	return len(b), nil
}

type tunnel struct {
	traffic byteCounters
	direct  device.DirectTraffic
	budget  *flowBudget
	ctx     context.Context
	dir     string
	names   *packet.Names
	handler atomic.Pointer[packet.Handler]
	done    chan struct{}
	stopUDP context.CancelFunc
}

func (t *tunnel) HandleTCP(c adapter.TCPConn) { t.handler.Load().HandleTCP(c) }
func (t *tunnel) HandleUDP(c adapter.UDPConn) { t.handler.Load().HandleUDP(c) }

// Only the connection supervisor replaces the active handler.
func (t *tunnel) replace(up *upstream) {
	if t.stopUDP != nil {
		t.stopUDP()
	}
	t.names.Replace(up.s)
	ctx, cancel := context.WithCancel(t.ctx)
	t.stopUDP = cancel
	h := &packet.Handler{
		Names: t.names, Peer: netip.MustParseAddr("198.18.0.2"), Client: up.c, Dir: t.dir,
		Owner: tcpIdentity, UDPOwner: udpIdentity, Emit: func(any) {},
		// Bound owner lookups separately so UDP bursts cannot starve TCP.
		Slots: make(chan struct{}, 128), UDPSlots: make(chan struct{}, 96),
		DNSStreamSlots: make(chan struct{}, 8), ProbeSlots: make(chan struct{}, 2),
		Admit: t.budget.admitTUN,
	}
	h.Flows.Dir = t.dir
	h.Flows.TrackDirect(&t.direct)
	if !t.names.Full {
		h.OtherDNS = otherDNS
	}
	h.UDPSession = func() (context.Context, device.Session) { return ctx, t.names.Policy() }
	t.handler.Store(h)
}

func (b *flowBudget) openTunnel(ctx context.Context, dir string, up *upstream, m mode) (*tunnel, error) {
	if startAdapter == nil {
		return nil, errors.New("В этой сборке нет драйвера TUN")
	}
	raw, e := startAdapter(ctx, m.scope, m.v6)
	if e != nil {
		return nil, e
	}
	t := &tunnel{budget: b, ctx: ctx, dir: dir, names: packet.NewNames(up.s, m.scope == "full"), done: make(chan struct{})}
	link, e := iobased.New(&packetPipe{ReadWriteCloser: raw, meter: &t.traffic}, 1500, 0)
	if e != nil {
		raw.Close()
		return nil, e
	}
	t.replace(up)
	stack, e := core.CreateStack(&core.Config{LinkEndpoint: link, TransportHandler: t})
	if e != nil {
		raw.Close()
		return nil, e
	}
	context.AfterFunc(ctx, func() { raw.Close() })
	go func() { link.Wait(); stack.Close(); close(t.done) }()
	if e = t.probe(); e != nil {
		raw.Close()
		return nil, e
	}
	return t, nil
}

func (t *tunnel) probe() error {
	ctx, cancel := context.WithTimeout(t.ctx, 13*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		h := t.handler.Load()
		token := h.BeginProbe()
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", packet.ProbeName(token)+".")
		if e == nil && len(ips) == 1 && ips[0].Unmap().String() == packet.ProbeAddress {
			conn, e := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", packet.ProbeEndpoint)
			if e == nil {
				until, _ := ctx.Deadline()
				conn.SetDeadline(until)
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				_, e = io.WriteString(conn, token[:32])
				var b [32]byte
				if e == nil {
					_, e = io.ReadFull(conn, b[:])
				}
				stop()
				conn.Close()
				if e == nil && string(b[:]) == token[32:] {
					if verifyDirect != nil && t.names.Full {
						return verifyDirect(ctx, t.names.Policy())
					}
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-t.done:
			return errors.New("Помощник TUN завершился")
		case <-time.After(400 * time.Millisecond):
		}
	}
	return errors.New("Windows не подтвердила DNS и передачу через TUN. Проверьте другие VPN и настройки DNS.")
}
