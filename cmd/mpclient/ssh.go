package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"multipassport.local/v2/internal/device"
)

// OpenSSH verifies the host key and authenticates the user. The destination
// IP always comes from the paired server that just completed mTLS.
func sshTarget(endpoint, publicPort string) (string, bool, error) {
	server, err := netip.ParseAddrPort(endpoint)
	if err != nil || !server.Addr().Is4() || server.Port() == 0 {
		return "", false, errors.New("неверный адрес сервера")
	}
	port, err := strconv.ParseUint(publicPort, 10, 16)
	if err != nil || port == 0 {
		return "", false, errors.New("неверный внешний порт SSH")
	}
	external := device.ExternalEndpoint(endpoint)
	if !external {
		if !server.Addr().IsPrivate() {
			return "", false, errors.New("нужен адрес сервера в локальной сети")
		}
		port = 22
	}
	if uint16(port) == server.Port() {
		return "", false, errors.New("для SSH нужен отдельный порт")
	}
	return netip.AddrPortFrom(server.Addr(), uint16(port)).String(), external, nil
}

func sshStdio(ctx context.Context, c device.Client, s device.Session, publicPort string) error {
	target, external, err := sshTarget(c.Endpoint, publicPort)
	if err != nil {
		return err
	}
	var conn net.Conn
	if external {
		// Use the ordinary public CONNECT policy. No LAN grants or special
		// command endpoint are added on the server.
		conn, _, err = c.Open(ctx, s.Revision, target, "ssh")
	} else {
		d := net.Dialer{Timeout: 6 * time.Second}
		conn, err = d.DialContext(ctx, "tcp4", target)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	return sshPipe(ctx, conn, os.Stdin, os.Stdout)
}

func sshPipe(ctx context.Context, conn net.Conn, in io.Reader, out io.Writer) error {
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, in)
		if err == nil {
			if half, ok := conn.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			}
		}
		if err != nil {
			done <- err
		}
	}()
	go func() {
		_, err := io.Copy(out, conn)
		done <- err
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}
