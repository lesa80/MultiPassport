// The capture process runs as the logged-in user. Its only extra capability
// is an already configured point-to-point utun on file descriptor zero.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/macclient/capture/packet"
)

type utun struct {
	*os.File
	closed  chan struct{}
	traffic *trafficCounters
}

func (u utun) Read(p []byte) (int, error) {
	for {
		n, err := u.File.Read(p)
		if err != nil {
			close(u.closed)
			return 0, err
		}
		if n > 4 && (binary.BigEndian.Uint32(p) == 2 && p[4]>>4 == 4 || binary.BigEndian.Uint32(p) == 30 && p[4]>>4 == 6) {
			// Packets read from the kernel are outgoing from the Mac.
			u.traffic.up.Add(uint64(n - 4))
			return n - 4, nil
		}
	}
}
func (u utun) Write(p []byte) (int, error) {
	if len(p) < 5 {
		return 0, io.ErrShortBuffer
	}
	switch p[4] >> 4 {
	case 4:
		binary.BigEndian.PutUint32(p, 2)
	case 6:
		binary.BigEndian.PutUint32(p, 30)
	default:
		return 0, errors.New("неизвестная версия IP")
	}
	n, err := u.File.Write(p)
	if err == nil && n == len(p) {
		u.traffic.down.Add(uint64(n - 4))
	}
	return max(0, n-4), err
}

func prepareEndpoint(c *device.Client) error {
	nic, err := lan(c.Endpoint)
	if err != nil {
		return err
	}
	return bindLAN(c, nic)
}

func run() error {
	if len(os.Args) != 3 || os.Geteuid() == 0 || os.Args[1] != "plan" && os.Args[1] != "capture" && os.Args[1] != "managed" || os.Args[2] != "full" && os.Args[2] != "scoped" {
		return errors.New("ожидается запуск от пользователя через mptun")
	}
	if os.Args[1] == "managed" {
		if err := receiveTunnel(); err != nil {
			return err
		}
	}
	parent := os.Getppid()
	if parent <= 1 {
		return errors.New("нет владельца туннеля")
	}
	go func() {
		for range time.Tick(time.Second) {
			if os.Getppid() != parent {
				os.Exit(0)
			}
		}
	}()
	dir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	var mode, iface string
	if os.Args[1] != "plan" {
		mode = os.Args[2]
	}
	root := device.SelectedDir(filepath.Join(dir, "Library", "Application Support", "MultiPassport2"))
	c, s, err := device.Connect(context.Background(), root, mode, func(c *device.Client) error {
		iface, err = lan(c.Endpoint)
		if err != nil {
			return err
		}
		return bindLAN(c, iface)
	}, nil)
	if err != nil {
		return err
	}
	full := os.Args[2] == "full"
	s, p, err := preflight(c, s, full, root)
	if err != nil {
		return err
	}
	if p.Interface != iface {
		return errors.New("изменение локальной сети во время проверки")
	}
	if os.Args[1] == "plan" {
		return json.NewEncoder(os.Stdout).Encode(p)
	}
	h := &packet.Handler{UDP: p.UDP, Names: packet.NewNames(s, full), Peer: netip.MustParseAddr("198.18.0.2"), Client: c, Dir: root, Slots: make(chan struct{}, 128), Owner: device.Owner, Emit: func(v any) { json.NewEncoder(os.Stdout).Encode(v) }}
	h.Flows.Dir = root
	h.SystemDestination = systemDestination
	h.SystemOwner = (*ownerChannel)(nil).systemOwner
	if os.Args[1] == "managed" {
		h.SystemOwner = newOwnerChannel(os.Stdout, os.Stdout).systemOwner
	}
	var counters trafficCounters
	u := utun{os.Stdin, make(chan struct{}), &counters}
	if os.Args[1] == "managed" {
		h.Flows.TrackDirect(&counters.direct)
	}
	link, err := iobased.New(u, 1500, 4)
	if err != nil {
		return err
	}
	stack, err := core.CreateStack(&core.Config{LinkEndpoint: link, TransportHandler: h})
	if err != nil {
		return err
	}
	defer stack.Close()
	// The supervisor waits for this record before installing any routes.
	if err = json.NewEncoder(os.Stdout).Encode(p); err != nil {
		return err
	}
	if os.Args[1] == "managed" {
		go counters.stream(os.Stderr, u.closed)
	}
	time.Sleep(2 * time.Second)
	return watch(h, s, p, u.closed)
}
func main() {
	if err := run(); err != nil {
		if len(os.Args) > 1 && os.Args[1] == "managed" || os.Getenv("MP_MANAGED") == "1" {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"captureError": err.Error()})
		}
		log.Fatal(err)
	}
}
