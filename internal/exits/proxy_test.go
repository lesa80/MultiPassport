package exits

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestProxyConfig(t *testing.T) {
	const cfg = `{"timeoutSeconds":6,"exits":{"test":{"type":"vpn","service":"test.service","httpProxy":"127.0.0.1:2080","probe":"https://example.org/"}}}`
	if _, err := Load(strings.NewReader(cfg)); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{"127.0.0.1", "192.168.1.12"}, {"2080", "0"}, {"test.service", ""}, {"vpn", "physical"},
	} {
		if _, err := Load(strings.NewReader(strings.Replace(cfg, pair[0], pair[1], 1))); err == nil {
			t.Fatal("invalid proxy accepted", pair)
		}
	}
}

func TestProxyOwner(t *testing.T) {
	e := Exit{HTTPProxy: "127.0.0.1:2080", Service: "test.service"}
	const listener = "LISTEN 0 4096 127.0.0.1:2080 0.0.0.0:* cgroup:/system.slice/test.service"
	const peer = "127.0.0.1:45789"
	const accepted = "ESTAB 0 0 127.0.0.1:2080 " + peer + " cgroup:/system.slice/test.service"
	if !e.ownsSocket(listener, "") || !e.ownsSocket(accepted, peer) {
		t.Fatal("matching service rejected")
	}
	if e.ownsSocket(listener, peer) || e.ownsSocket(accepted, peer+"1") || e.ownsSocket(accepted+".other", peer) || e.ownsSocket("", "") {
		t.Fatal("unexpected socket accepted")
	}
}

func TestPreferExistingTunnel(t *testing.T) {
	e := Exit{Type: "vpn", HTTPProxy: "127.0.0.1:2080", Address: "172.19.0.1"}
	link := Link{Device: "tun9", Addresses: []string{e.Address}}
	got, err := e.devices(context.Background(), []Link{link})
	if err != nil || len(got) != 1 || got[0] != link.Device {
		t.Fatal(got, err)
	}
}

func TestProxyConnect(t *testing.T) {
	for _, status := range []string{"200 OK", "502 Bad Gateway"} {
		t.Run(status, func(t *testing.T) {
			client, proxy := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			go func() {
				defer proxy.Close()
				req, err := http.ReadRequest(bufio.NewReader(proxy))
				if err != nil || req.Method != "CONNECT" || req.Host != "example.invalid:443" {
					return
				}
				io.WriteString(proxy, "HTTP/1.1 "+status+"\r\n\r\nearly data")
			}()
			conn, err := openTunnel(client, "example.invalid:443")
			if status == "502 Bad Gateway" {
				if err == nil || !strings.Contains(err.Error(), "502") {
					t.Fatal("expected 502", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(conn)
			if err != nil || string(data) != "early data" {
				t.Fatal(string(data), err)
			}
		})
	}
}
