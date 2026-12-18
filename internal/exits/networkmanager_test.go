package exits

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestManagedTunnel(t *testing.T) {
	const pattern = "VPN client ({device})"
	const up = "tun1:tun:connected:VPN client (tun1)"
	const other = "tun0:tun:connected (externally):tun0\n"
	for _, dev := range []string{"tun1", "tun7"} {
		got, err := networkManagerDevice(other+strings.ReplaceAll(up, "tun1", dev), pattern)
		if err != nil || got != dev {
			t.Fatal(got, err)
		}
	}
	for _, line := range []string{other, "tun1:tun:disconnected:VPN client (tun1)", "tun1:tun:connected:VPN client (tun9)", "eth0:ethernet:connected:VPN client (eth0)"} {
		if _, err := networkManagerDevice(line, pattern); !errors.Is(err, errNoDevice) {
			t.Fatal(line, err)
		}
	}
	if _, err := networkManagerDevice(up+"\n"+strings.ReplaceAll(up, "tun1", "tun2"), pattern); err == nil {
		t.Fatal("ambiguous tunnel")
	}
}

func TestDNSFallbackStaysOnPhysicalDevice(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"resolvectl": "echo 'Link 3 (wifi0):'",
		"nmcli": `[ "$*" = "-g IP4.DNS device show wifi0" ] || exit 1
echo '192.168.1.1 | 192.168.1.2 | 192.168.1.1'`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	physical := Exit{Type: "physical"}
	got, err := physical.Servers(context.Background(), "wifi0")
	if err != nil || !slices.Equal(got, []string{"192.168.1.1", "192.168.1.2"}) {
		t.Fatal(got, err)
	}
	if _, err = physical.Servers(context.Background(), "ethernet0"); err == nil {
		t.Fatal("used DNS from different interface")
	}
	if _, err = (Exit{Type: "vpn"}).Servers(context.Background(), "wifi0"); err == nil {
		t.Fatal("unexpected DNS fallback for VPN")
	}
}
