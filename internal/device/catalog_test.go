package device

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPickerLegacyPaths(t *testing.T) {
	dir := t.TempDir()
	const addr = "192.168.1.10:8010"
	for name, val := range map[string]string{"endpoint": addr, "servers": addr + "\n" + addr + "\n203.0.113.11:9999"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(val), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := savedPaths(dir); len(got) != 2 || got[0].External || !got[1].External {
		t.Fatal(got)
	}
	if err := os.WriteFile(filepath.Join(dir, "servers"), []byte("127.0.0.1:8080"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := savedPaths(dir); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestCatalogSelectAndRefresh(t *testing.T) {
	root := filepath.Join(t.TempDir(), "device")
	add := func(dir, addr string) []byte {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		k := filepath.Join(dir, "server.pem")
		if err := Generate(k, true); err != nil {
			t.Fatal(err)
		}
		cert, err := Public(k)
		if err != nil {
			t.Fatal(err)
		}
		for file, data := range map[string][]byte{"server.crt": cert, "endpoint": []byte(addr), "group-switches.json": []byte(addr)} {
			if err = os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		leaf, err := ReadPeer(filepath.Join(dir, "server.crt"))
		if err != nil {
			t.Fatal(err)
		}
		return leaf.Raw
	}
	const local = "192.168.1.10:8010"
	a := add(root, local)
	if SelectedDir(root) != root || len(SavedServers(root)) != 1 {
		t.Fatal("legacy")
	}
	pin := sha256.Sum256([]byte("second"))
	id := hex.EncodeToString(pin[:])
	second := filepath.Join(catalog(root), id)
	add(second, "192.168.1.12:8011")
	if err := SelectServer(root, id); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"../", "missing", ""} {
		if SelectServer(root, wrong) == nil || SelectedDir(root) != second {
			t.Fatal("unsafe switch")
		}
	}
	encode := func(v ServerInfo) string {
		data, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(data)
	}
	for _, name := range []string{"Дом", "Офис"} {
		err := rememberServer(second, encode(ServerInfo{Name: name, Addresses: []string{local, "203.0.113.11:9999"}}))
		if err != nil {
			t.Fatal(err)
		}
		rows := SavedServers(root)
		if len(rows) != 2 || len(rows[0].Paths) != 1 || len(rows[1].Paths) != 2 ||
			rows[1].Paths[0] != (ServerPath{Address: local}) ||
			rows[1].Paths[1] != (ServerPath{Address: "203.0.113.11:9999", External: true}) ||
			!rows[1].Selected || rows[1].Name != name || rows[0].Selected {
			t.Fatal(rows)
		}
	}
	if rememberServer(second, encode(ServerInfo{Name: "Bad", Addresses: []string{"127.0.0.1:8888"}})) == nil {
		t.Fatal("bad address")
	}
	list, err := sealedAddresses(second, "203.0.113.9:9999")
	if err != nil || len(list) != 2 || list[1] != "203.0.113.11:9999" {
		t.Fatal(list, err)
	}
	code, _, _ := Invitation(local, a)
	if AddServer(context.Background(), root, code, nil) == nil || SelectedDir(root) != second {
		t.Fatal("duplicate")
	}
	if SelectServer(root, "original") != nil || SelectedDir(root) != root {
		t.Fatal("restore")
	}
	g, err := os.ReadFile(filepath.Join(root, "group-switches.json"))
	if err != nil || string(g) != local {
		t.Fatal("changed groups")
	}
	if err := RemoveServer(root, id); err != nil {
		t.Fatal(err)
	}
	if SelectedDir(root) != root || len(SavedServers(root)) != 1 {
		t.Fatal("inactive removal changed selection")
	}
	if data, err := os.ReadFile(filepath.Join(root, "group-switches.json")); err != nil || string(data) != local {
		t.Fatal("active preferences changed")
	}
}

func TestForgetLocalServer(t *testing.T) {
	root := filepath.Join(t.TempDir(), "device")
	other := hex.EncodeToString(make([]byte, 32))
	second := filepath.Join(catalog(root), other)
	for _, p := range []string{root, second} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(p, "identity.pem")
		if err := Generate(key, true); err != nil {
			t.Fatal(err)
		}
		cert, err := Public(key)
		if err != nil {
			t.Fatal(err)
		}
		for file, data := range map[string][]byte{"server.crt": cert, "endpoint": []byte("example.org:443"), "group-switches.json": []byte("{}")} {
			if err = os.WriteFile(filepath.Join(p, file), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(root, "unrelated"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "../device", "selected"} {
		if RemoveServer(root, id) == nil {
			t.Fatal("unsafe ID")
		}
	}
	if err := RemoveServer(root, "original"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "unrelated")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "identity.pem")); !os.IsNotExist(err) {
		t.Fatal("identity left")
	}
	if SelectedDir(root) != second || len(SavedServers(root)) != 1 {
		t.Fatal("selection")
	}
	if err := RemoveServer(root, other); err != nil {
		t.Fatal(err)
	}
	if len(SavedServers(root)) != 0 || SelectedDir(root) != root {
		t.Fatal("last removal")
	}
}
