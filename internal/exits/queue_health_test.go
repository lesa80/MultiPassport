package exits

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestQueueHealthFallback(t *testing.T) {
	cfg := pilot(t)
	cfg.Groups["two"] = []string{"sota", "direct"}
	before := cfg.Revision()
	now := time.Unix(200, 0)
	q := QueueHealth{now: func() time.Time { return now }}
	ctx := q.Context(context.Background())
	links := []Link{{Index: 36, Device: "tun2", Addresses: []string{"10.10.0.1"}}, {Index: 2, Device: "eth0", Physical: true}}
	attempts := 0
	dial := func(_ Exit, _ context.Context, dev, target string) (net.Conn, error) {
		if dev == "tun2" {
			attempts++
			return nil, &resolverTimeout{context.DeadlineExceeded}
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	test := func(target string, n int, groups ...string) {
		t.Helper()
		conn, result, err := cfg.connectQueue(ctx, groups, target+":443", links, dial)
		if err != nil || result.Exit != "direct" || attempts != n {
			t.Fatalf("attempts %d: %+v %v", attempts, result, err)
		}
		conn.Close()
	}
	test("one.test", 1, "two")
	test("ONE.test.", 2, "secondary", "default")
	test("two.test", 3, "two")
	test("third.test", 3, "secondary", "default")
	test("another.test", 3, "two")
	if _, _, err := cfg.connect(ctx, "secondary", "only.test:443", links, dial); err == nil || attempts != 4 {
		t.Fatal("single rule must try its sole permitted VPN")
	}
	if cfg.Revision() != before {
		t.Fatal("routing changed")
	}
	now = now.Add(pauseWindow)
	test("four.test", 5, "two")
	test("five.test", 6, "two")
	links[0].Index++
	test("new.test", 7, "two")
}

func TestQueueHealthSignals(t *testing.T) {
	now := time.Unix(200, 0)
	q := QueueHealth{now: func() time.Time { return now }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	links := []Link{{Device: "vpn0", Index: 7}}
	ticket := func(paused bool) queueAttempt {
		t.Helper()
		_, skip := q.begin("vpn", "vpn0", links, true)
		if skip != paused {
			t.Fatalf("skip %v", skip)
		}
		b, _ := q.begin("vpn", "vpn0", links, false)
		return b
	}
	dns := &resolverTimeout{context.DeadlineExceeded}
	ticket(false).observe(ctx, "x.test:80", dns)
	now = now.Add(failureWindow + 1)
	ticket(false).observe(ctx, "y.test:80", dns)
	ticket(false).observe(ctx, "z.test:80", errors.New("NXDOMAIN"))
	ticket(false).observe(ctx, "z.test:80", context.DeadlineExceeded)
	ticket(false).observe(ctx, "z.test:80", nil)
	ticket(false).observe(ctx, "one.test:80", dns)
	cancel()
	ticket(false).observe(ctx, "two.test:80", dns)
	stale := ticket(false)
	stale.report("", false)
	ticket(true).observe(context.Background(), "other.test:80", nil)
	stale.report("", true)
	if q.Paused([]State{{ID: "vpn", LinkIndex: 7}})["vpn"] == 0 {
		t.Fatal("missing pause")
	}
	ticket(true).report("", true)
	old := ticket(false)
	links[0].Index++
	ticket(false)
	old.report("", false)
	ticket(false)
}

func TestQueueHealthConcurrent(t *testing.T) {
	var q QueueHealth
	var wg sync.WaitGroup
	links := []Link{{Device: "dev", Index: 1}}
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, _ := q.begin("vpn", "dev", links, true)
			a.report("example.test", false)
			q.Paused([]State{{ID: "vpn", LinkIndex: 1}})
		}()
	}
	wg.Wait()
}

func TestRecoveryUsesUnitBinding(t *testing.T) {
	e := Exit{Type: "vpn", Service: "demo.service", AutoLink: "unit:demo.service", Transport: "direct", Probe: "https://first.test"}
	cfg := Config{Exits: map[string]Exit{"a": e}, Health: map[string]HealthPolicy{"a": {Interval: 15, Threshold: 3, Cooldown: 300, AutoReconnect: true, ConfirmURL: "https://second.test"}}}
	if err := cfg.validateHealth(); err != nil {
		t.Fatal(err)
	}
	e.Service = "other.service"
	cfg.Exits["a"] = e
	if cfg.validateHealth() == nil {
		t.Fatal("mismatched service accepted")
	}
}
