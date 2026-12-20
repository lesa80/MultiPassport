package main

import (
	"fmt"
	"multipassport.local/v2/macclient/capture/packet"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
)

func hold(t *testing.T, b *flowBudget, app string, udp, proxy bool, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		release := b.acquire(app, udp, proxy)
		if release == nil {
			t.Fatalf("%s denied after %d, totals %+v", app, i, b.used)
		}
		t.Cleanup(release)
	}
}

func TestBudgetSharedAcrossTrafficAndPolicyRefresh(t *testing.T) {
	b := new(flowBudget)
	s := profile()
	tun := tunnel{ctx: t.Context(), budget: b, names: packet.NewNames(s, true)}
	up := &upstream{s: s}
	tun.replace(up)
	h := tun.handler.Load()
	for range appUDPLimit {
		release := h.Admit("Heavy.EXE", true)
		if release == nil {
			t.Fatal("early rejection")
		}
		t.Cleanup(release)
	}
	tun.replace(up)
	if tun.handler.Load().Admit("heavy.exe", true) != nil {
		t.Fatal("replaced handler reset allowance")
	}
	hold(t, b, "heavy.exe", false, false, appLimit-appUDPLimit)
	p := proxy{ctx: t.Context(), budget: b, slots: make(chan struct{}, 64), addr: netip.MustParseAddrPort("127.0.0.1:12345"), owner: func(_, _ netip.AddrPort) string { return "HEAVY.exe" }}
	p.current.Store(up)
	r := httptest.NewRequest(http.MethodConnect, "example.org:443", nil)
	r.RemoteAddr = "127.0.0.1:12346"
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatal(w.Code)
	}
	hold(t, b, "browser.exe", false, false, 10)
	hold(t, b, "voice.exe", true, false, 8)
	hold(t, b, "http.exe", false, true, 4)
}

func TestBudgetProtectsSmallApplications(t *testing.T) {
	b := new(flowBudget)
	hold(t, b, "a", true, false, 64)
	hold(t, b, "b", true, false, 24)
	if b.admitTUN("c", true) != nil {
		t.Fatal("no TCP reserve")
	}
	hold(t, b, "c", false, false, 16)
	if b.admitTUN("c", false) != nil {
		t.Fatal("small app reserve consumed")
	}
	for i := range 4 {
		name := fmt.Sprint(i)
		hold(t, b, name, false, false, 4)
		if b.admitTUN(name, false) != nil {
			t.Fatal("small app exceeded reserve")
		}
	}
	if b.admitTUN("extra", false) != nil {
		t.Fatal("global limit exceeded")
	}
}

func TestBudgetProtectsUDPAndProxy(t *testing.T) {
	b := new(flowBudget)
	hold(t, b, "a", false, true, appProxyLimit)
	if b.acquire("A", false, true) != nil {
		t.Fatal("proxy limit exceeded")
	}
	hold(t, b, "b", false, true, 16)
	hold(t, b, "a", false, false, 32)
	hold(t, b, "c", false, false, 8)
	hold(t, b, "d", false, false, 4)
	hold(t, b, "e", false, false, 4)
	if b.admitTUN("f", false) != nil {
		t.Fatal("no UDP reserve")
	}
	hold(t, b, "voice", true, false, 4)
}

func TestBudgetConcurrentAdmissionAndRelease(t *testing.T) {
	var b flowBudget
	var wg sync.WaitGroup
	releases := make(chan func(), 512)
	for range cap(releases) {
		wg.Go(func() {
			if done := b.admitTUN("bulk", true); done != nil {
				releases <- done
			}
		})
	}
	wg.Wait()
	if len(releases) != appUDPLimit {
		t.Fatal(len(releases))
	}
	close(releases)
	for done := range releases {
		wg.Go(done)
	}
	wg.Wait()
	if len(b.apps) != 0 || b.used != (flowCount{}) {
		t.Fatal("leaked quota")
	}
	hold(t, &b, "bulk", true, false, appUDPLimit)
}
