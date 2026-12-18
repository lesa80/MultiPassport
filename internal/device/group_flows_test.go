package device

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReorderOnlyInvalidatesSharedFlows(t *testing.T) {
	start := groupSelection{Queue: []string{"direct", "vpn"}, QueueChange: "a"}
	f := GroupFlow{start: start, groups: []string{"direct", "vpn"}}
	next := groupSelection{Queue: []string{"vpn", "direct"}, QueueChange: "b"}
	if f.stale(next) {
		t.Fatal("explicit queue interrupted")
	}
	f.shared = true
	if !f.stale(next) || f.stale(start) {
		t.Fatal("shared queue did not react to a reorder")
	}
	next.Queue = start.Queue
	if !f.stale(next) {
		t.Fatal("quick reorder and reset missed")
	}
}

func TestGroupSwitchClosesBothEnds(t *testing.T) {
	r := &GroupFlows{Dir: t.TempDir(), active: map[*GroupFlow]struct{}{}}
	save := func(data string) {
		t.Helper()
		name := filepath.Join(r.Dir, "group-switches.json")
		if err := os.WriteFile(name+".tmp", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(name+".tmp", name); err != nil {
			t.Fatal(err)
		}
	}
	type ends struct{ app, server net.Conn }
	add := func(binding string, groups ...string) ends {
		t.Helper()
		s, err := readSelections(r.Dir)
		if err != nil {
			t.Fatal(err)
		}
		peer, app := net.Pipe()
		remote, server := net.Pipe()
		f := &GroupFlow{owner: r, binding: binding, start: s[binding], groups: groups, Remote: remote, cancel: func() {}}
		r.mu.Lock()
		r.active[f] = struct{}{}
		r.mu.Unlock()
		if !f.Attach(peer) {
			t.Fatal("attach failed")
		}
		t.Cleanup(func() { f.Close(); app.Close(); server.Close(); peer.Close() })
		return ends{app, server}
	}
	closed := func(pair ends) {
		t.Helper()
		for _, c := range []net.Conn{pair.app, pair.server} {
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err != io.EOF {
				t.Fatal("expected close", err)
			}
		}
	}
	tcp := add("mac", "office")
	udp := add("mac", "office", "reserve")
	other := add("mac", "reserve")
	otherDevice := add("desktop", "office")
	go r.watch()
	save(`{"mac":{"disabled":["office"],"changes":{"office":"a"}}}`)
	closed(tcp)
	closed(udp)
	local := add("mac", "office")
	save(`{"mac":{"disabled":[],"changes":{"office":"b"}}}`)
	closed(local)
	// Two switches coalesced into one filesystem event.
	active := add("mac", "office")
	save(`{"mac":{"disabled":[],"changes":{"office":"d"}}}`)
	closed(active)
	for _, p := range []ends{other, otherDevice} {
		for _, c := range []net.Conn{p.app, p.server} {
			if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal("unrelated socket closed", err)
			}
		}
	}
}

func TestPendingSwitchAndLegacyPreferences(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &GroupFlows{Dir: t.TempDir(), active: map[*GroupFlow]struct{}{}}
	f := &GroupFlow{owner: r, binding: "mac", groups: []string{"vpn"}, cancel: cancel}
	r.active[f] = struct{}{}
	path := filepath.Join(r.Dir, "group-switches.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if r.refresh() || ctx.Err() != nil {
		t.Fatal("bad preferences caused a disconnect")
	}
	if err := os.WriteFile(path, []byte(`{"mac":["vpn"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !r.refresh() || ctx.Err() == nil || f.Attach(nil) {
		t.Fatal("pending dial survived switch")
	}
}
