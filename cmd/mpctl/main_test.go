package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"multipassport.local/v2/internal/control"
	"multipassport.local/v2/internal/exits"
)

func TestTunnel(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	if err := os.MkdirAll(filepath.Dir(control.Socket()), 0700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", control.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, success := range []bool{true, false} {
		done := make(chan error, 1)
		go func() {
			c, err := l.Accept()
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			r := bufio.NewReader(c)
			req, err := http.ReadRequest(r)
			if err != nil {
				done <- err
				return
			}
			if req.Method != "CONNECT" || req.Host != "example.org:443" || req.Header.Get("X-MP-Via") != "external" {
				done <- fmt.Errorf("unexpected request %v", req)
				return
			}
			if !success {
				_, err = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 7\r\n\r\noffline")
			} else {
				_, err = io.WriteString(c, "HTTP/1.1 200 OK\r\nX-MP-Result: {\"exit\":\"sota\",\"device\":\"tun9\"}\r\n\r\n")
				if err == nil {
					_, err = io.CopyN(c, r, 4)
				}
			}
			done <- err
		}()
		var result exits.Result
		conn, err := tunnel(context.Background(), "external", "example.org:443", &result)
		if !success {
			if err == nil || !strings.Contains(err.Error(), "offline") || conn != nil {
				t.Fatalf("expected error, got %v", err)
			}
		} else {
			if err != nil || result.Exit != "sota" || result.Device != "tun9" {
				t.Fatalf("result=%v err=%v", result, err)
			}
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, err = io.WriteString(conn, "ping")
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			_, err = io.ReadFull(conn, buf)
			conn.Close()
			if err != nil || string(buf) != "ping" {
				t.Fatalf("payload=%q err=%v", buf, err)
			}
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
