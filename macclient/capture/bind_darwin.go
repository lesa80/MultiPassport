package main

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
	"multipassport.local/v2/internal/device"
)

func bindLAN(c *device.Client, name string) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	c.Prepare = func(d *net.Dialer) {
		d.Control = func(_, _ string, raw syscall.RawConn) error {
			var e error
			err := raw.Control(func(fd uintptr) {
				e = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			})
			if err != nil {
				return err
			}
			return e
		}
	}
	return nil
}
