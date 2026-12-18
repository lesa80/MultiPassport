package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestManagedDescriptor(t *testing.T) {
	// Replacing stdin must stay confined to a child process.
	if os.Getenv("MP_DESCRIPTOR_TEST") == "1" {
		if err := receiveTunnel(); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(os.Stdin, b[:]); err != nil || b[0] != 'V' {
			t.Fatal("wrong descriptor")
		}
		return
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(pair[0]), "parent")
	peer := os.NewFile(uintptr(pair[1]), "worker")
	defer parent.Close()
	defer peer.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.Write([]byte("V")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Sendmsg(pair[0], []byte("T"), unix.UnixRights(int(r.Fd())), nil, 0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestManagedDescriptor$")
	cmd.Env = append(os.Environ(), "MP_DESCRIPTOR_TEST=1")
	cmd.Stdout = peer
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
}
