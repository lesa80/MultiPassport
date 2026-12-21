package device

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const ServerInfoHeader = "X-MP-Server-Info"

type ServerInfo struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
}

func ValidServerName(v string) bool {
	return strings.TrimSpace(v) == v && utf8.RuneCountInString(v) <= 48 && AppName.MatchString(v)
}

// Metadata comes only from a pinned TLS response. An older server can omit it.
// Keep the original invitation and credential files intact for rollback.
func rememberServer(dir, raw string) error {
	if dir == "" || raw == "" {
		return nil
	}
	var info ServerInfo
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(b) > 1024 || json.Unmarshal(b, &info) != nil || !ValidServerName(info.Name) {
		return errors.New("неверное имя сервера")
	}
	if len(info.Addresses) > 0 {
		if _, err = invitationTargets(strings.Join(info.Addresses, "\n")); err != nil {
			return err
		}
	}
	dst := filepath.Join(dir, "server.json")
	data, _ := json.Marshal(info)
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return saveServers(dst, string(data))
}

func ServerLabel(dir string) string { return serverInfo(dir).Name }

func serverInfo(dir string) ServerInfo {
	var v ServerInfo
	b, err := os.ReadFile(filepath.Join(dir, "server.json"))
	if err != nil || json.Unmarshal(b, &v) != nil || !ValidServerName(v.Name) {
		return ServerInfo{}
	}
	return v
}

// The original device directory is never moved. Each additional server owns its
// credentials, group choices and address cache. Names are never used as paths.
type SavedServer struct {
	Paths    []ServerPath `json:"paths"`
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Address  string       `json:"address"`
	Selected bool         `json:"selected"`
}

func catalog(root string) string { return filepath.Clean(root) + ".servers" }
func validID(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == 64 && err == nil && strings.ToLower(id) == id
}
func SelectedDir(root string) string {
	data, err := os.ReadFile(filepath.Join(catalog(root), "selected"))
	if os.IsNotExist(err) || string(data) == "original" {
		return root
	}
	if err != nil || !validID(string(data)) {
		return filepath.Join(catalog(root), "unavailable")
	}
	return filepath.Join(catalog(root), string(data))
}

func saved(dir, id string, selected bool) (SavedServer, bool) {
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return SavedServer{}, false
	}
	ep, err := os.ReadFile(filepath.Join(dir, "endpoint"))
	if err != nil {
		return SavedServer{}, false
	}
	info := serverInfo(dir)
	address := strings.TrimSpace(string(ep))
	if len(info.Addresses) > 0 {
		address = info.Addresses[0]
	}
	if info.Name == "" {
		info.Name = address
	}
	return SavedServer{Paths: savedPaths(dir), ID: id, Name: info.Name, Address: address, Selected: selected}, true
}

func SavedServers(root string) []SavedServer {
	out := []SavedServer{}
	active := SelectedDir(root)
	if v, ok := saved(root, "original", active == root); ok {
		out = append(out, v)
	}
	dirs, _ := os.ReadDir(catalog(root))
	for _, d := range dirs {
		if !d.IsDir() || !validID(d.Name()) {
			continue
		}
		path := filepath.Join(catalog(root), d.Name())
		if v, ok := saved(path, d.Name(), active == path); ok {
			out = append(out, v)
		}
	}
	return out
}

func SelectServer(root, id string) error {
	dir := root
	if id != "original" {
		if !validID(id) {
			return errors.New("неизвестный сервер")
		}
		dir = filepath.Join(catalog(root), id)
	}
	if _, ok := saved(dir, id, true); !ok {
		return errors.New("сервер не найден")
	}
	if _, err := ReadPeer(filepath.Join(dir, "server.crt")); err != nil {
		return errors.New("нет сертификата сервера")
	}
	if err := os.MkdirAll(catalog(root), 0700); err != nil {
		return err
	}
	return saveServers(filepath.Join(catalog(root), "selected"), id)
}

func AddServer(ctx context.Context, root, code string, vault KeyStore) error {
	_, pin, _, err := parseInvitation(code)
	if err != nil {
		return err
	}
	id := hex.EncodeToString(pin)
	dir := filepath.Join(catalog(root), id)
	if _, err = os.Lstat(dir); err == nil {
		return errors.New("сервер уже добавлен")
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err = os.Lstat(root); os.IsNotExist(err) {
		dir = root
		id = "original"
	} else if err != nil {
		return err
	} else if cert, e := ReadPeer(filepath.Join(root, "server.crt")); e == nil {
		sum := sha256.Sum256(cert.Raw)
		if bytes.Equal(sum[:], pin) {
			return errors.New("сервер уже добавлен")
		}
	}
	if _, err = os.Lstat(dir); err == nil {
		return errors.New("сервер уже добавлен")
	}
	if err = os.MkdirAll(catalog(root), 0700); err != nil {
		return err
	}
	if err = pair(ctx, dir, code, false, "", vault); err != nil {
		return err
	}
	return SelectServer(root, id)
}

// RemoveServer forgets one local binding. The original directory may also hold
// application state, so only move the known binding files, never the whole tree.
func RemoveServer(root, id string) error {
	if root == "" || (id != "original" && !validID(id)) {
		return errors.New("неизвестный сервер")
	}
	base := catalog(root)
	if err := os.MkdirAll(base, 0700); err != nil {
		return err
	}
	if fi, err := os.Lstat(base); err != nil || !fi.IsDir() {
		return errors.New("недоступный каталог серверов")
	}
	dir := root
	if id != "original" {
		dir = filepath.Join(base, id)
	}
	rows := SavedServers(root)
	row, ok := saved(dir, id, SelectedDir(root) == dir)
	if !ok {
		return errors.New("сервер не найден")
	}
	tmp, err := os.MkdirTemp(base, ".forget-")
	if err != nil {
		return err
	}
	var moved []string
	rollback := func(cause error) error {
		for _, name := range moved {
			cause = errors.Join(cause, os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)))
		}
		return errors.Join(cause, os.Remove(tmp))
	}
	for _, name := range []string{"endpoint", "identity.pem", "identity.sealed", "server.crt", "server.json", "servers", "group-switches.json"} {
		from := filepath.Join(dir, name)
		info, err := os.Lstat(from)
		if os.IsNotExist(err) && name != "endpoint" {
			continue
		}
		if err != nil {
			return rollback(err)
		}
		if !info.Mode().IsRegular() {
			return rollback(errors.New("неожиданный тип файла привязки"))
		}
		if err = os.Rename(from, filepath.Join(tmp, name)); err != nil {
			return rollback(err)
		}
		moved = append(moved, name)
	}
	if row.Selected {
		if len(rows) == 1 {
			err = os.Remove(filepath.Join(base, "selected"))
			if os.IsNotExist(err) {
				err = nil
			}
		} else {
			err = errors.New("не удалось выбрать другой сервер")
			for _, other := range rows {
				if other.ID != id {
					err = SelectServer(root, other.ID)
					if err == nil {
						break
					}
				}
			}
		}
		if err != nil {
			return rollback(err)
		}
	}
	// Only an empty profile directory can be removed.
	_ = os.Remove(dir)
	return os.RemoveAll(tmp)
}
