package checks

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"multipassport.local/v2/internal/device"
)

func TestQUICReply(t *testing.T) {
	for _, valid := range []bool{false, true} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(time.Second))
		go func() {
			defer b.Close()
			q := make([]byte, 1200)
			if n, err := device.ReadPacket(b, q); err != nil || n != len(q) {
				return
			}
			reply := []byte{128, 0, 0, 0, 0}
			reply = append(reply, q[14:23]...)
			reply = append(reply, q[5:14]...)
			reply = append(reply, 0, 0, 0, 1)
			if !valid {
				reply[8] ^= 1
			}
			device.WritePacket(b, reply)
		}()
		err := checkQUIC(a)
		a.Close()
		if (err == nil) != valid {
			t.Fatal(valid, err)
		}
	}
}

func TestLiveUDP(t *testing.T) {
	dir := os.Getenv("MP_UDP_TEST_DIR")
	if dir == "" {
		t.Skip("requires an enrolled device with UDP enabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, s, err := device.Connect(ctx, dir, "proxy", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Settings == nil || s.Settings.UDP == "" || len(s.Checks) == 0 {
		t.Fatal("UDP not enabled")
	}
	successes := 0
	targets := s.Checks
	if extra := os.Getenv("MP_UDP_TEST_HOST"); extra != "" {
		targets = []string{net.JoinHostPort(extra, "443")}
	}
	for _, host := range targets {
		found := false
		for _, rule := range s.Targets {
			if rule.Protocol != "tcp" && rule.Matches(host) {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		r := Check(ctx, c, s, "", host, "udp4", true)
		t.Logf("%s %s %s %d ms %s", host, r.Exit, r.Interface, r.Millis, r.Error)
		if r.Error == "" {
			successes++
		}
	}
	if successes == 0 {
		t.Fatal("no QUIC response")
	}
}
