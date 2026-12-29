package main

import (
	"encoding/json"
	"io"
	"sync/atomic"
	"time"

	"multipassport.local/v2/internal/device"
)

type trafficCounters struct {
	down, up atomic.Uint64
	direct   device.DirectTraffic
}

type trafficFrame struct {
	Nanos                          int64
	Down, Up, DirectDown, DirectUp uint64
}

func (c *trafficCounters) snapshot(elapsed time.Duration) trafficFrame {
	return trafficFrame{elapsed.Nanoseconds(), c.down.Load(), c.up.Load(), c.direct.Down.Load(), c.direct.Up.Load()}
}

// Managed stderr is a private pipe to the UI. Keep stats off the privileged
// helper socket. Only this goroutine performs I/O, never the packet loop.
func (c *trafficCounters) stream(w io.Writer, closed <-chan struct{}) {
	start := time.Now()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	enc := json.NewEncoder(w)
	for {
		if enc.Encode(c.snapshot(time.Since(start))) != nil {
			return
		}
		select {
		case <-tick.C:
		case <-closed:
			return
		}
	}
}
