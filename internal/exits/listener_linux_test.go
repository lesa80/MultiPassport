package exits

import (
	"net"
	"syscall"
	"testing"
	"time"
)

func TestDeviceListenerPinsReplies(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	check := func(socket syscall.Conn) {
		t.Helper()
		raw, err := socket.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var index int
		var optErr error
		if err := raw.Control(func(fd uintptr) {
			const soBindToIfIndex = 62 // Linux SO_BINDTOIFINDEX, missing in syscall on amd64.
			index, optErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, soBindToIfIndex)
		}); err != nil {
			t.Fatal(err)
		}
		if optErr != nil || index != lo.Index {
			t.Fatalf("bound interface %d, want %d: %v", index, lo.Index, optErr)
		}
	}
	listener, err := ListenDevice("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	check(listener.(*net.TCPListener))
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	check(conn.(*net.TCPConn))
}

func TestDeviceListenerNeedsOwnedAddress(t *testing.T) {
	for _, address := range []string{"0.0.0.0:0", "127.0.0.2:0", "[::1]:0"} {
		if ln, err := ListenDevice(address); err == nil {
			ln.Close()
			t.Fatalf("unexpected listener on %s", address)
		}
	}
}
