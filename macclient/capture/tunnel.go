package main

import (
	"errors"
	"golang.org/x/sys/unix"
)

// In managed mode stdout is a full-duplex, authenticated helper socket.
// Only the utun descriptor changes hands. No application data is relayed by root.
func receiveTunnel() error {
	tag := make([]byte, 1)
	control := make([]byte, unix.CmsgSpace(4))
	n, m, flags, _, err := unix.Recvmsg(1, tag, control, 0)
	if err != nil || n != 1 || tag[0] != 'T' || flags&unix.MSG_CTRUNC != 0 {
		return errors.New("не удалось получить utun от помощника")
	}
	msgs, err := unix.ParseSocketControlMessage(control[:m])
	if err != nil || len(msgs) != 1 {
		return errors.New("неверное сообщение помощника")
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return errors.New("ожидается один дескриптор utun")
	}
	fd := fds[0]
	if fd == 0 {
		return nil
	}
	defer unix.Close(fd)
	return unix.Dup2(fd, 0)
}
