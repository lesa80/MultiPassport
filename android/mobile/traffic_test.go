package mobile

import (
	"bytes"
	"context"
	"multipassport.local/v2/internal/device"
	"testing"
	"time"
)

func TestMeteredTunDirection(t *testing.T) {
	m := &meteredTun{ReadWriter: bytes.NewBufferString("abc")}
	m.Read(make([]byte, 5))
	m.Read(make([]byte, 5))
	m.Write([]byte("12345"))
	if m.down.Load() != 5 || m.up.Load() != 3 {
		t.Fatal("wrong direction or counted EOF")
	}
}

func TestOutletStreamCancel(t *testing.T) {
	var s outletStream
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	stopped := make(chan struct{})
	watch := func(ctx context.Context, emit func(device.OutletSample) error) error {
		emit(device.OutletSample{Millis: 1234})
		close(started)
		<-ctx.Done()
		defer close(stopped)
		return emit(device.OutletSample{Millis: 2345})
	}
	s.sample(ctx, true, watch)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no subscription")
	}
	if f, phase, g := s.sample(ctx, true, watch); phase != "live" || f == nil || f.Millis != 1234 || g != 1 {
		t.Fatal("missing server sample")
	}
	s.sample(ctx, false, watch)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("reader leaked")
	}
	if f, p, _ := s.sample(ctx, false, watch); f != nil || p != "off" {
		t.Fatal("stale sample")
	}
}
