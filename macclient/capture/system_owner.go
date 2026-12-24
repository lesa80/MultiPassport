package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"multipassport.local/v2/internal/device"
)

type ownerRequest struct {
	ID    uint32 `json:"httpsOwner"`
	Port  uint16 `json:"port"`
	Index uint16 `json:"index"`
	V6    bool   `json:"v6"`
}

type ownerReply struct {
	PID  int    `json:"pid"`
	ID   uint32 `json:"id"`
	Name string `json:"name"`
}

func ownerTuple(src, dst string) (ownerRequest, bool) {
	local, err := netip.ParseAddrPort(src)
	if err != nil || local.Port() == 0 {
		return ownerRequest{}, false
	}
	remote, err := netip.ParseAddrPort(dst)
	if err != nil || remote.Port() != 443 || remote.Addr().Zone() != "" {
		return ownerRequest{}, false
	}
	v6 := remote.Addr().Is6()
	if v6 {
		if local.Addr() != netip.MustParseAddr("fd4d:5054:3200::1") || !device.Virtual6.Contains(remote.Addr()) {
			return ownerRequest{}, false
		}
	} else if local.Addr() != netip.MustParseAddr("198.18.0.1") || !netip.MustParsePrefix("198.18.0.0/16").Contains(remote.Addr()) {
		return ownerRequest{}, false
	}
	raw := remote.Addr().As16()
	index := binary.BigEndian.Uint16(raw[14:])
	return ownerRequest{Port: local.Port(), Index: index, V6: v6}, index >= 4 && index < 65535
}

// The descriptor is the existing private, full-duplex helper channel.
// Only managed sessions have one. No terminal, TCP or local proxy requests.
type ownerChannel struct {
	mu      sync.Mutex
	next    uint32
	w       io.Writer
	replies chan ownerReply
}

func newOwnerChannel(r io.Reader, w io.Writer) *ownerChannel {
	ch := &ownerChannel{w: w, replies: make(chan ownerReply, 1)}
	go func() {
		defer close(ch.replies)
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 1024), 1024)
		for scanner.Scan() {
			var reply ownerReply
			if json.Unmarshal(scanner.Bytes(), &reply) != nil || reply.ID == 0 {
				return
			}
			ch.replies <- reply
		}
	}()
	return ch
}

func (ch *ownerChannel) systemOwner(src, dst, verifiedSNI string) (device.Process, string) {
	started := time.Now()
	req, ok := ownerTuple(src, dst)
	if !ok {
		return device.Process{}, "tuple"
	}
	if ch == nil {
		return device.Process{}, "channel"
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	ch.next++
	if ch.next == 0 {
		ch.next++
	}
	req.ID = ch.next
	if json.NewEncoder(ch.w).Encode(req) != nil {
		return device.Process{}, "channel"
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		select {
		case reply, open := <-ch.replies:
			if !open {
				return device.Process{}, "channel"
			}
			// Never reuse a delayed response for a subsequent connection.
			if reply.ID != req.ID {
				continue
			}
			if !device.AppName.MatchString(reply.Name) || reply.Name == "." || reply.Name == ".." {
				return device.Process{}, "socket"
			}
			// The system download daemon is shared. Only admit Apple update
			// downloads after the packet handler matched SNI to the DNS mapping.
			// A successful check still goes through the user's routing rules.
			if reply.Name == "nsurlsessiond" {
				switch verifiedSNI {
				case "updates.cdn-apple.com", "swcdn.apple.com", "swdownload.apple.com":
				default:
					return device.Process{}, "policy"
				}
			}
			return device.Process{Name: reply.Name, Identity: device.SignedApp(reply.PID, started)}, ""
		case <-timer.C:
			return device.Process{}, "timeout"
		}
	}
}

func systemDestination(target, dst string) bool {
	host, port, err := net.SplitHostPort(target)
	return err == nil && port == "443" && target != dst && net.ParseIP(host) == nil
}
