package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSSHTarget(t *testing.T) {
	for _, tc := range []struct {
		endpoint, port, want string
		external             bool
	}{
		{"192.168.1.25:18784", "2222", "192.168.1.25:22", false},
		{"203.0.113.10:9999", "2222", "203.0.113.10:2222", true},
		{"203.0.113.10:9999", "9999", "", false},
		{"203.0.113.10:9999", "0", "", false},
		{"203.0.113.10:9999", "65536", "", false},
		{"203.0.113.10:9999", "other.net:22", "", false},
		{"198.18.0.2:9999", "2222", "", false},
		{"127.0.0.1:9999", "2222", "", false},
	} {
		addr, external, err := sshTarget(tc.endpoint, tc.port)
		if (err != nil) != (tc.want == "") || addr != tc.want || external != tc.external {
			t.Fatal(tc, addr, external, err)
		}
	}
}

func TestSSHPipeDrainsReply(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		c.Write(append([]byte("reply:"), b...))
	}()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var out bytes.Buffer
	if err := sshPipe(ctx, conn, strings.NewReader("payload"), &out); err != nil || out.String() != "reply:payload" {
		t.Fatal(err, out.String())
	}
}
