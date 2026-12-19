package exits

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestDNSRace(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fail    int
		missing bool
		want    int
	}{
		{"first answer", 0, false, 1}, {"second UDP", 2, false, 3}, {"authoritative negative", 0, true, 1}, {"bounded errors", 3, false, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			_, err := raceDNS(context.Background(), time.Second, func(tcp bool) ([]net.IP, error) {
				n := int(calls.Add(1))
				if tcp != (n == 2) {
					t.Errorf("transport %t for attempt %d", tcp, n)
				}
				if tc.missing {
					return nil, &net.DNSError{IsNotFound: true}
				}
				if n <= tc.fail {
					return nil, errors.New("unreachable")
				}
				return []net.IP{net.IPv4(192, 0, 2, 7)}, nil
			})
			if int(calls.Load()) != tc.want || (err != nil) != (tc.missing || tc.fail == 3) {
				t.Fatalf("%d calls: %v", calls.Load(), err)
			}
		})
	}
}

func TestDNSDeadlineAndLateAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	ips, err := raceDNS(ctx, 10*time.Millisecond, func(tcp bool) ([]net.IP, error) {
		if tcp {
			close(ready)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		<-ready
		return []net.IP{net.IPv4(192, 0, 2, 7)}, nil
	})
	if err != nil || len(ips) != 1 {
		t.Fatal(ips, err)
	}
	cancel()
	if _, err := raceDNS(ctx, time.Millisecond, func(bool) ([]net.IP, error) { t.Error("lookup after cancellation"); return nil, nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// The UDP listener drops all queries. The same endpoint must receive a
// length-prefixed TCP question, without relying on the machine's DNS.
func TestDNSSameEndpointTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := listener.Addr().String()
	blocker, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		var size uint16
		if binary.Read(c, binary.BigEndian, &size) != nil || size < 12 {
			return
		}
		q := make([]byte, size)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		const question = "\x04test\x07example\x00\x00\x01\x00\x01"
		if len(q) < 12+len(question) || string(q[12:12+len(question)]) != question {
			return
		}
		reply := append(q[:2:2], []byte("\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"+question)...)
		reply = append(reply, 192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 7)
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
	}()
	ips, err := lookupDNS(context.Background(), &net.Dialer{}, addr, "test.example.", "ip4")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
		t.Fatal(ips, err)
	}
}

func TestFamilyProbeRequiresOnlyNegativeAAndPositiveAAAA(t *testing.T) {
	missing := &net.DNSError{IsNotFound: true}
	for _, tc := range []struct {
		name   string
		second error
		aaaa   string
		want   bool
	}{
		{"only AAAA", missing, "2001:db8::1", true},
		{"A exists elsewhere", nil, "2001:db8::1", false},
		{"timeout", &net.DNSError{IsTimeout: true}, "2001:db8::1", false},
		{"missing both", missing, "", false},
		{"wrong family", missing, "192.0.2.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &FamilyProbe{}
			p.observe("wifi", "192.0.2.53", missing)
			p.observe("vpn", "192.0.2.54", tc.second)
			got := p.confirm(context.Background(), func(_ context.Context, path resolverPath) ([]net.IP, error) {
				if tc.second != missing {
					t.Fatal("probe after ambiguous or positive A response")
				}
				switch path {
				case resolverPath{"wifi", "192.0.2.53"}:
					return nil, missing
				case resolverPath{"vpn", "192.0.2.54"}:
					return []net.IP{net.ParseIP(tc.aaaa)}, nil
				default:
					t.Fatal("unrelated resolver")
				}
				return nil, nil
			})
			if got != tc.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestRetryLookupSameTunnel(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first         error
		index         int
		path, enabled bool
		calls         int
	}{
		{"recovers", context.DeadlineExceeded, 9, true, true, 2},
		{"replaced interface", context.DeadlineExceeded, 10, true, true, 1},
		{"changed transport", context.DeadlineExceeded, 9, false, true, 1},
		{"queue", context.DeadlineExceeded, 9, true, false, 1},
		{"negative", &net.DNSError{IsNotFound: true}, 9, true, true, 1},
		{"success", nil, 9, true, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			if tc.enabled {
				ctx = context.WithValue(ctx, dnsRetryKey{}, dnsRetry{9, func(context.Context) bool { return tc.path }})
			}
			n := 0
			_, err := retryLookup(ctx, func(i int) bool { return i == tc.index }, func() ([]net.IP, error) {
				n++
				if n == 1 {
					return nil, tc.first
				}
				return []net.IP{net.IPv4(192, 0, 2, 1)}, nil
			})
			var timeout *resolverTimeout
			if n != tc.calls || errors.As(err, &timeout) != (tc.calls == 1 && tc.first == context.DeadlineExceeded) || n == 2 && err != nil {
				t.Fatal(n, err)
			}
		})
	}
}
