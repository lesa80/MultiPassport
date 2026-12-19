package packet

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// The synthetic pool already reserves .0 through .3. This endpoint never
// forwards an application stream, returns policy data or resolves a public name.
const ProbeSuffix = "tun.multipassport.test"
const ProbeAddress = "198.18.0.3"
const ProbeEndpoint = ProbeAddress + ":443"

type probeState struct {
	sync.Mutex
	ticket   string
	deadline time.Time
	resolved bool
}

// A different DNS question per check avoids resolver caches. The second half
// of the ticket is only returned on the tunnel after a fresh mTLS session.
func (h *Handler) BeginProbe() string {
	var b [32]byte
	rand.Read(b[:])
	p := &h.probe
	p.Lock()
	defer p.Unlock()
	p.ticket = hex.EncodeToString(b[:])
	p.deadline = time.Now().Add(18 * time.Second)
	p.resolved = false
	return p.ticket
}
func ProbeName(ticket string) string { return ticket[:16] + "." + ProbeSuffix }
func reserved(host string) bool {
	return host == ProbeSuffix || strings.HasSuffix(host, "."+ProbeSuffix)
}
func (p *probeState) resolve(name string) bool {
	p.Lock()
	defer p.Unlock()
	if p.ticket == "" || name != ProbeName(p.ticket) || !time.Now().Before(p.deadline) {
		return false
	}
	p.resolved = true
	return true
}

func (h *Handler) serveProbe(c net.Conn) {
	c.SetDeadline(time.Now().Add(2 * time.Second))
	var request [32]byte
	if _, err := io.ReadFull(c, request[:]); err != nil {
		return
	}
	p := &h.probe
	p.Lock()
	if !p.resolved || p.ticket == "" || !time.Now().Before(p.deadline) || subtle.ConstantTimeCompare(request[:], []byte(p.ticket[:32])) != 1 {
		p.Unlock()
		return
	}
	reply := p.ticket[32:]
	p.ticket = ""
	p.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	until, _ := ctx.Deadline()
	c.SetDeadline(until)
	s, err := h.Client.Session(ctx)
	old := h.Names.Policy()
	if err != nil || s.Device != old.Device || s.Revision != old.Revision || !s.TUNEnabled() || h.Names.Full && !s.PublicTCP {
		return
	}
	io.WriteString(c, reply)
}
