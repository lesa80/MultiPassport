package mobile

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/macclient/capture/packet"
)

func TestCancelReleasesTunBeforeWorkerReturns(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	peer := os.NewFile(uintptr(fds[0]), "peer")
	conn, err := net.FileConn(peer)
	peer.Close()
	if err != nil {
		unix.Close(fds[1])
		t.Fatal(err)
	}
	defer conn.Close()
	e := NewEngine(t.TempDir(), new(fakePlatform))
	defer e.Close()
	e.names = packet.NewNames(device.Session{}, true)
	if err := e.Start(fds[1]); err != nil {
		t.Fatal(err)
	}
	e.Cancel()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("TUN duplicate still open after cancel: %v", err)
	}
}

func TestFullProfile(t *testing.T) {
	s := device.Session{PublicTCP: true, Checks: []string{"example.org:443"}, Settings: &device.ClientSettings{Scope: "full"}}
	if validate(s) != nil {
		t.Fatal("full rejected")
	}
	for _, mode := range []string{"proxy", "scoped", ""} {
		s.Settings.Scope = mode
		if validate(s) == nil {
			t.Fatal(mode)
		}
	}
	s.Settings.Scope = "full"
	s.Settings.IPv6 = true
	if validate(s) == nil {
		t.Fatal("unsupported IPv6 accepted")
	}
	s.Settings.IPv6 = false
	s.PublicTCP = false
	if validate(s) == nil {
		t.Fatal("no public permission")
	}
}

func TestUDPChangeCancelsDatagramsOnly(t *testing.T) {
	e := NewEngine(t.TempDir(), new(fakePlatform))
	defer e.Close()
	e.udpCtx, e.stopUDP = context.WithCancel(e.ctx)
	s := device.Session{Settings: &device.ClientSettings{Scope: "full", UDP: "rules"}}
	e.names = packet.NewNames(s, true)
	addr, _ := e.names.Assign("example.org")
	initial, _ := e.datagramSession()
	e.replacePolicy(s)
	if initial.Err() != nil {
		t.Fatal("unchanged policy interrupted UDP")
	}
	s.Settings = &device.ClientSettings{Scope: "full"}
	e.replacePolicy(s)
	next, policy := e.datagramSession()
	if initial.Err() == nil || next.Err() != nil || e.ctx.Err() != nil || policy.Settings.UDP != "" {
		t.Fatal("wrong cancellation scope")
	}
	if host, ok := e.names.Destination(addr.String() + ":443"); !ok || host != "example.org:443" {
		t.Fatal("lost DNS mapping")
	}
	e.Cancel()
	if next.Err() == nil {
		t.Fatal("datagram context survived engine shutdown")
	}
}

type fakePlatform struct {
	Platform
	bound bool
}

func (f *fakePlatform) DnsServers(string) string { return "invalid 192.0.2.1" }
func TestDirectRoutesUseBoundNetwork(t *testing.T) {
	p := new(fakePlatform)
	engine := NewEngine(t.TempDir(), p)
	defer engine.Close()
	if engine.CheckRoutes() == nil {
		t.Fatal("checked before tunnel setup")
	}
	for _, tc := range []struct {
		kind, address string
		mustBind      bool
	}{
		{"auto", "192.0.2.23:443", true},
		{"auto", "*.example.org:0", true},
		{"wifi", "192.0.2.23:443", false},
		{"", "example.org:443", false},
	} {
		p.bound = false
		s := device.Session{Targets: []device.Target{{LocalInterface: tc.kind, Address: tc.address}}}
		engine.names = packet.NewNames(s, true)
		err := engine.CheckRoutes()
		if p.bound != tc.mustBind || (err != nil) != tc.mustBind {
			t.Fatal(tc, p.bound, err)
		}
	}
}
func (f *fakePlatform) Bind(int, string) bool { f.bound = true; return false }
func (f *fakePlatform) InterfaceName(kind string) string {
	if kind == "wifi" {
		return ""
	}
	return "rmnet0"
}
func (f *fakePlatform) IsSelf(s string) bool      { return s == "192.168.1.2" }
func (f *fakePlatform) Lookup(s, k string) string { return "192.168.1.1" }
func TestDirectLimits(t *testing.T) {
	for _, x := range []struct {
		host, kind    string
		private, bind bool
	}{
		{"127.0.0.1", "", true, false}, {"192.168.1.2", "", true, false}, {"198.18.0.7", "", true, false},
		{"example.org", "", false, false}, {"example.org", "wifi", true, false}, {"example.org", "auto", true, true},
	} {
		p := new(fakePlatform)
		_, _, err := direct(context.Background(), p, device.Decision{Target: net.JoinHostPort(x.host, "443"), Network: "tcp4"}, x.private, x.kind)
		if err == nil || p.bound != x.bind {
			t.Fatal(x, err, p.bound)
		}
	}
}
func TestNoSecretOnInvalidInvitation(t *testing.T) {
	d := filepath.Join(t.TempDir(), "binding")
	if Pair(d, "MP2.invalid", &fakePlatform{}) == nil {
		t.Fatal("bad invitation accepted")
	}
	if _, e := os.Stat(d); !os.IsNotExist(e) {
		t.Fatal(e)
	}
}
func TestMobileGroupsWire(t *testing.T) {
	d := t.TempDir()
	s := device.Session{Revision: "key", Groups: []device.Group{{ID: "corp"}, {ID: "wan"}}, DefaultQueue: []string{"wan"}, QueueGroups: []string{"wan"}, Targets: []device.Target{{Address: "*.corp.test:0", Primary: "corp"}}, PublicTCP: true}
	if err := os.WriteFile(filepath.Join(d, "group-switches.json"), []byte(`{"key":{"queue":[],"disabled":["corp"],"changes":{"corp":"1"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	off, err := s.Disabled(d)
	if err != nil || strings.Join(off, ",") != "corp" {
		t.Fatal(off, err)
	}
	if _, ok := s.LocalRule("mail.corp.test:443", "Android", "tcp4", off); !ok {
		t.Fatal("direct rule not selected")
	}
	if _, ok := s.LocalRule("example.org:443", "Android", "tcp4", off); ok {
		t.Fatal("unexpected bypass")
	}
}

func TestRoamKeepsDNSButUpdatesPolicy(t *testing.T) {
	s := device.Session{Revision: "phone", RulesRevision: "1"}
	old := NewEngine(t.TempDir(), new(fakePlatform))
	old.names = packet.NewNames(s, true)
	defer old.Close()
	addr, ok := old.names.Assign("example.org")
	if !ok {
		t.Fatal("no virtual IP")
	}
	s.RulesRevision = "2"
	old.Cancel()
	next := &Engine{names: packet.NewNames(s, true), dir: old.dir}
	next.ReuseNames(old)
	old.replacePolicy(device.Session{Revision: "phone", RulesRevision: "stale"})
	if name, ok := next.names.Destination(addr.String() + ":443"); !ok || name != "example.org:443" || next.names.Policy().RulesRevision != "2" {
		t.Fatal("cached IP lost")
	}
	s.Revision = "other"
	other := &Engine{names: packet.NewNames(s, true), dir: old.dir}
	other.ReuseNames(next)
	if _, ok := other.names.Destination(addr.String() + ":443"); ok {
		t.Fatal("wrong device")
	}
}

func TestAndroidOwnerCompatibility(t *testing.T) {
	const raw = "org.test.app|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|Плеер"
	if p := androidOwner(raw, false); p.Identity != nil || p.Name != "org.test.app" {
		t.Fatal("old server", p)
	}
	if p := androidOwner(raw, true); p.Identity == nil || p.Identity.Label != "Плеер" || !p.Identity.ValidFor(p.Name) {
		t.Fatal(p)
	}
	for _, v := range []string{"Android", "mpcapture", "org.test.app|bad|X", "org.test.app"} {
		if androidOwner(v, true).Identity != nil {
			t.Fatal(v)
		}
	}
}

func TestInternalProbePermission(t *testing.T) {
	s := device.Session{PublicTCP: true, TUN: true}
	if validate(s) != nil {
		t.Fatal("empty list must not block TUN")
	}
	s.TUN = false
	if validate(s) == nil {
		t.Fatal("proxy-only grant accepted")
	}
	s.Checks = []string{"unreachable.invalid:443"}
	if validate(s) != nil {
		t.Fatal("legacy profile rejected")
	}
}
