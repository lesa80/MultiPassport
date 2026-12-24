package main

import (
	"context"
	"multipassport.local/v2/internal/exits"
	"testing"
	"time"
)

func TestNetworkScheduleBurstAndLateSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	changes := make(chan time.Time, 1)
	calls := 0
	scheduleNetwork(ctx, changes, func(trigger time.Time) bool {
		calls++
		switch calls {
		case 1:
			changes <- time.Now()
		case 2:
			if trigger.IsZero() || time.Since(trigger) < 140*time.Millisecond {
				t.Fatal("missing debounce")
			}
			return true
		case 3:
			if !trigger.IsZero() {
				t.Fatal("expected fast retry without netlink")
			}
			cancel()
		}
		return false
	})
	if calls != 3 {
		t.Fatalf("got %d reconciliations", calls)
	}
}

func TestRecoverySlots(t *testing.T) {
	cfg := exits.Config{Exits: map[string]exits.Exit{"a": {Type: "vpn"}}, SystemRoutes: []exits.SystemRoute{
		{Kind: "gateway", Exit: "a", Disabled: true}, {Kind: "return"}, {Kind: "gateway", Exit: "a", Auto: true},
	}}
	states := []exits.State{{ID: "a", Attached: true, Error: "no parent"}}
	status := networkStatus{Rows: []networkRow{{Kind: "return"}, {Kind: "gateway", Waiting: "нет шлюза"}}}
	if got := routeSamples(cfg, states, status, nil)["a"].waiting; got != "нет шлюза" {
		t.Fatal(got)
	}
	states[0].Attached = false
	if got := routeSamples(cfg, states, status, nil)["a"].waiting; got == "нет шлюза" || got == "" {
		t.Fatal(got)
	}
	states[0] = exits.State{ID: "a", Devices: []string{"tun1"}, LinkIndex: 5}
	status.Rows[1].Waiting = ""
	old := routeSamples(cfg, states, status, nil)["a"]
	states[0].LinkIndex++
	if old.waiting != "" || old.identity == routeSamples(cfg, states, status, nil)["a"].identity {
		t.Fatal("recreated tunnel missed")
	}
}

func TestRecoveryNoStaleOrDuplicateProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var m recoveryMonitor
	started := make(chan context.Context, 4)
	check := func(job context.Context, id, raw string) (event, error) {
		started <- job
		<-job.Done()
		return event{Status: 200}, nil
	}
	set := func(identity, why string) {
		m.observe(ctx, map[string]routeSample{"one": {identity: identity, waiting: why, probe: "https://example.org"}}, time.Time{}, check)
	}
	set("tun1", "")
	set("tun1", "")
	set("", "no tunnel")
	set("", "no gateway")
	if len(started) > 0 || len(m.events) != 3 {
		t.Fatal("duplicate, startup or down probe")
	}
	set("tun1", "")
	set("tun1", "")
	var first context.Context
	select {
	case first = <-started:
	case <-ctx.Done():
		t.Fatal("no recovery probe")
	}
	set("tun2", "")
	select {
	case <-first.Done():
	case <-ctx.Done():
		t.Fatal("old check not cancelled")
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("no replacement check")
	}
	m.observe(ctx, nil, time.Time{}, check)
	m.Lock()
	defer m.Unlock()
	if len(m.routes) != 0 || len(started) != 0 || len(m.events) != 5 {
		t.Fatal("stale result")
	}
}

func TestRecoveryProbeTransientFailure(t *testing.T) {
	var m recoveryMonitor
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	calls := 0
	probe := func(ctx context.Context, id, url string) (event, error) {
		calls++
		if calls == 1 {
			return event{Status: 503}, nil
		}
		return event{Status: 200}, nil
	}
	m.observe(ctx, map[string]routeSample{"one": {waiting: "gateway"}}, time.Time{}, probe)
	m.observe(ctx, map[string]routeSample{"one": {probe: "https://example.org"}}, time.Time{}, probe)
	for ctx.Err() == nil {
		m.Lock()
		w := m.routes["one"]
		if !w.Pending {
			defer m.Unlock()
			if calls != 2 || w.Result == nil || w.Result.Status != 200 {
				t.Fatal("site did not recover")
			}
			return
		}
		m.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("retry timed out")
}

func TestPreparedIsNotOnline(t *testing.T) {
	cfg := exits.Config{Exits: map[string]exits.Exit{"v": {Type: "vpn", Service: "demo.service", AutoLink: "unit:demo.service", Transport: "lan"}, "lan": {Type: "physical"}}, SystemRoutes: []exits.SystemRoute{{Kind: "gateway", Exit: "v", Auto: true}}}
	states := []exits.State{{ID: "v", Devices: []string{"tun1"}, ParentDevice: "eth0"}}
	targets := []exits.SystemTarget{{Kind: "gateway", Device: "eth0", Physical: true, LinkKey: "key", Addresses: []string{"8.8.8.8"}, Port: 443, Protocol: "tcp"}}
	status := networkStatus{Rows: []networkRow{{Kind: "gateway", Device: "eth0", Addresses: []string{"8.8.8.8"}, Port: 443, Protocol: "tcp"}}}
	var n networkClient
	n.recordGateways(cfg, targets, status, states)
	if len(n.known) != 0 {
		t.Fatal("old helper")
	}
	status.CanPrepare = true
	n.recordGateways(cfg, targets, status, states)
	if len(n.known) != 1 {
		t.Fatal("not remembered")
	}
	status.Rows[0].Prepared = true
	if routeSamples(cfg, states, status, nil)["v"].waiting == "" {
		t.Fatal("prepared was reported as live")
	}
	n.recordGateways(cfg, targets, status, states)
	if len(n.known) != 0 {
		t.Fatal("mismatched acknowledgement")
	}
}

func TestLateOwnerAfterNetworkEvent(t *testing.T) {
	var m recoveryMonitor
	samples := map[string]routeSample{"v": {waiting: "missing", missing: true}}
	if !m.observe(context.Background(), samples, time.Now(), nil) || m.observe(context.Background(), samples, time.Time{}, nil) {
		t.Fatal("missing VPN needs exactly one follow-up after a network event")
	}
	if len(m.events) != 1 {
		t.Fatal("duplicated outage")
	}
}

func TestDirectSocketsDuringEndpointSelection(t *testing.T) {
	cfg := exits.Config{Exits: map[string]exits.Exit{"v": {Type: "vpn", Service: "demo.service", AutoLink: "unit:demo.service", Transport: "base"}, "base": {Type: "physical"}}, SystemRoutes: []exits.SystemRoute{{Auto: true, Exit: "v", Kind: "gateway"}}}
	state := exits.State{ID: "v", LinkIndex: 3, Devices: []string{"tun1"}, ParentDevice: "eth0", Probe: "https://example.org"}
	states := []exits.State{state}
	status := networkStatus{Available: true, Rows: []networkRow{{Kind: "gateway", Waiting: "Шлюз VPN не определён"}}}
	direct := status.withDirectPaths(cfg, states)
	if direct.Rows[0].DirectDevice != "eth0" || direct.Rows[0].Waiting == "" || status.Rows[0].DirectDevice != "" {
		t.Fatal("expected separate evidence, no installed pin")
	}
	got := routeSamples(cfg, states, status, nil)["v"]
	if !got.refresh || got.waiting != "" || got.missing {
		t.Fatal(got)
	}
	var m recoveryMonitor
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.observe(ctx, map[string]routeSample{"v": {waiting: "offline"}}, time.Time{}, nil)
	checked := make(chan bool, 1)
	if !m.observe(ctx, map[string]routeSample{"v": got}, time.Time{}, func(ctx context.Context, id, raw string) (event, error) {
		checked <- id == "v" && raw == state.Probe
		return event{Status: 200}, nil
	}) {
		t.Fatal("stopped looking for the final endpoint")
	}
	select {
	case ok := <-checked:
		if !ok {
			t.Fatal("wrong exit")
		}
	case <-time.After(time.Second):
		t.Fatal("no probe until gateway becomes unique")
	}
	for _, bad := range []func(*networkRow, *exits.State){
		func(r *networkRow, s *exits.State) { s.Error = "no socket" },
		func(r *networkRow, s *exits.State) { s.ParentDevice = "" },
		func(r *networkRow, s *exits.State) { s.Observed = &exits.Observation{Parent: "other", Device: "tun1"} },
		func(r *networkRow, s *exits.State) { r.Prepared = true },
		func(r *networkRow, s *exits.State) { r.Waiting = "Ожидание физического шлюза" },
	} {
		r, s := status.Rows[0], state
		bad(&r, &s)
		if routeSamples(cfg, []exits.State{s}, networkStatus{Available: true, Rows: []networkRow{r}}, nil)["v"].waiting == "" {
			t.Fatal("unproven path")
		}
	}
	cfg.SystemRoutes[0].Auto = false
	if routeSamples(cfg, states, status, nil)["v"].waiting == "" {
		t.Fatal("manual rule bypassed")
	}
}

func TestRecoveryDNSDeadline(t *testing.T) {
	timeout := event{Error: "timeout", Result: exits.Result{DNSTimeout: true}}
	if recoveryDelay(timeout, 6, 25*time.Second) != 500*time.Millisecond || recoveryDelay(timeout, 8, 25*time.Second) != 0 || recoveryDelay(timeout, 4, 30*time.Second) != 0 {
		t.Fatal("DNS recovery budget")
	}
	for _, e := range []event{{Status: 200}, {Status: 403}, {Error: "DNS NXDOMAIN"}, {Status: 503}} {
		if recoveryDelay(e, 3, time.Second) != 0 {
			t.Fatal("prolonged non-timeout probe")
		}
	}
}

func TestRouteResponseInterruptsBothRecoveryLevels(t *testing.T) {
	const id = "dynamic"
	const url = "https://example.org"
	m := recoveryMonitor{routes: make(map[string]*routeWatch)}
	w := &routeWatch{probe: url, cancel: func() {}}
	m.routes[id] = w
	respond := func(exit string) {
		m.verify(context.Background(), id, w, func(context.Context, string, string) (event, error) {
			e := event{Status: 200}
			e.Exit = exit
			return e, nil
		})
	}
	s := healthStatus{Checked: 1, Failures: 2, Attempts: 1, triedMenu: true, State: "failed"}
	respond("other")
	if m.breakStreak(id, url, &s) {
		t.Fatal("foreign exit")
	}
	respond(id)
	m.observe(context.Background(), map[string]routeSample{id: {waiting: "no socket", probe: url}}, time.Time{}, nil)
	if m.breakStreak(id, url+"/new", &s) {
		t.Fatal("wrong probe")
	}
	if !m.breakStreak(id, url, &s) || s.secondLevel() || s.Attempts != 0 || s.Failures != 0 {
		t.Fatal(s)
	}
	now := time.Now().Add(time.Second)
	if s.record(now, policyForTest, "failed", "gone") || s.Failures != 1 || m.breakStreak(id, url, &s) {
		t.Fatal("old result reused", s)
	}
}
