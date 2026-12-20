package main

import (
	"bytes"
	"net"
	"testing"
)

func TestCurrentWindowsUser(t *testing.T) {
	v := vault{}
	plain := []byte("temporary test")
	cipher, err := v.Seal(plain)
	if err != nil || bytes.Equal(plain, cipher) {
		t.Fatal("DPAPI protect", err)
	}
	recovered, err := v.Unseal(cipher)
	if err != nil || !bytes.Equal(plain, recovered) {
		t.Fatal("DPAPI unprotect", err)
	}
}

func TestWindowsSocketOwner(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peer, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	server, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	remote := server.RemoteAddr().(*net.TCPAddr).AddrPort()
	local := server.LocalAddr().(*net.TCPAddr).AddrPort()
	if name := owner(remote, local); name == "" {
		t.Fatal("expected the test process")
	}
	if owner(remote, remote) != "" {
		t.Fatal("accepted wrong tuple")
	}
}
