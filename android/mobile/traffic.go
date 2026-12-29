package mobile

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"multipassport.local/v2/internal/device"
)

// Android reads outgoing packets from the VPN fd and writes incoming packets to it.
// Only count successful bytes, without crossing the Java bridge on the packet path.
type meteredTun struct {
	io.ReadWriter
	down, up atomic.Int64
}

func (t *meteredTun) Read(p []byte) (int, error) {
	n, err := t.ReadWriter.Read(p)
	if n > 0 {
		t.up.Add(int64(n))
	}
	return n, err
}

func (t *meteredTun) Write(p []byte) (int, error) {
	n, err := t.ReadWriter.Write(p)
	if n > 0 {
		t.down.Add(int64(n))
	}
	return n, err
}

type outletStream struct {
	mu         sync.Mutex
	cancel     context.CancelFunc
	frame      *device.OutletSample
	phase      string
	generation int64
}

type watchFunc func(context.Context, func(device.OutletSample) error) error

// Frames are immutable. A cancelled reader must never overwrite a new subscription.
func (s *outletStream) sample(parent context.Context, enabled bool, watch watchFunc) (*device.OutletSample, string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !enabled || parent.Err() != nil {
		if s.cancel != nil {
			s.cancel()
			s.cancel = nil
		}
		s.frame = nil
		s.phase = "off"
	} else if s.cancel == nil {
		var ctx context.Context
		ctx, s.cancel = context.WithCancel(parent)
		s.phase = "waiting"
		go s.listen(ctx, watch)
	}
	return s.frame, s.phase, s.generation
}

func (s *outletStream) listen(ctx context.Context, watch watchFunc) {
	delay := 6 * time.Second
	for ctx.Err() == nil {
		first := true
		_ = watch(ctx, func(f device.OutletSample) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if first {
				s.generation++
				first = false
			}
			s.frame = &f
			s.phase = "live"
			return nil
		})
		s.mu.Lock()
		if ctx.Err() != nil {
			s.mu.Unlock()
			return
		}
		s.frame = nil
		s.phase = "retry"
		s.mu.Unlock()
		if !first {
			delay = 6 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(2*delay, 2*time.Minute)
	}
}

// Traffic returns a local snapshot even when the server lacks traffic support.
// Called after Start. Cancelling the Engine closes the authenticated reader as well.
func (e *Engine) Traffic(enabled bool) string {
	frame, phase, epoch := e.outlets.sample(e.ctx, enabled, e.client.WatchOutlets)
	data, _ := json.Marshal(struct {
		DirectDown, DirectUp uint64
		Down, Up, Epoch      int64
		Phase                string
		Frame                *device.OutletSample
	}{e.direct.Down.Load(), e.direct.Up.Load(), e.tun.down.Load(), e.tun.up.Load(), epoch, phase, frame})
	return string(data)
}
