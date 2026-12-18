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
		if len(rows) != 2 || !rows[1].Selected || rows[1].Name != name || rows[0].Selected {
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
}
