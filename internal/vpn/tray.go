package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Use each client's exported StatusNotifierItem menu, never screen coordinates,
// cached numeric action IDs or VPN credentials.
type Tray struct{ bus, menu string }
type variant struct{ Data json.RawMessage }

func busCall(dst any, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "busctl", append([]string{"--user", "--timeout=3s", "--json=short", "--"}, args...)...).Output()
	if err != nil {
		return fmt.Errorf("D-Bus %s: %w", args[0], err)
	}
	if dst == nil {
		return nil
	}
	var reply variant
	if err := json.Unmarshal(out, &reply); err != nil {
		return err
	}
	return json.Unmarshal(reply.Data, dst)
}

func Find(exe string) (Tray, error) {
	if exe == "" {
		return Tray{}, fmt.Errorf("не указан trayExecutable")
	}
	return find(exe, func(actual string) bool { return actual == exe })
}

// Match the exact system unit and the live tray binary to the same Debian
// package. Do not guess by labels, PIDs saved on disk or a VPN brand.
func FindForUnit(unit string) (Tray, error) {
	if !regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.@-]*[.]service$").MatchString(unit) {
		return Tray{}, fmt.Errorf("неверное имя службы")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	read := func(cmd string, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, cmd, args...).Output()
		return strings.TrimSpace(string(out)), err
	}
	path, err := read("systemctl", "show", "--property=FragmentPath", "--value", "--", unit)
	if err != nil || path != "/usr/lib/systemd/system/"+unit && path != "/lib/systemd/system/"+unit {
		return Tray{}, fmt.Errorf("нет системного файла службы %s", unit)
	}
	owner, err := read("dpkg-query", "-S", path)
	pkg, file, ok := strings.Cut(owner, ": ")
	if err != nil || !ok || file != path || !regexp.MustCompile("^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$").MatchString(pkg) {
		return Tray{}, fmt.Errorf("не удалось определить пакет %s", unit)
	}
	files, err := read("dpkg-query", "-L", pkg)
	if err != nil {
		return Tray{}, err
	}
	approved, err := packagePaths(files, path)
	if err != nil {
		return Tray{}, err
	}
	return find(unit, func(actual string) bool { return approved[actual] })
}

func packagePaths(files, unit string) (map[string]bool, error) {
	paths := map[string]bool{}
	for _, f := range strings.Split(files, "\n") {
		if !filepath.IsAbs(f) || filepath.Clean(f) != f {
			continue
		}
		dir := filepath.Dir(f)
		if (dir == "/lib/systemd/system" || dir == "/usr/lib/systemd/system") && strings.HasSuffix(f, ".service") && f != unit {
			return nil, fmt.Errorf("пакет содержит несколько системных служб")
		}
		paths[f] = true
	}
	if !paths[unit] {
		return nil, fmt.Errorf("служба не принадлежит пакету")
	}
	return paths, nil
}

func find(exe string, matches func(string) bool) (Tray, error) {
	var items []string
	if err := busCall(&items, "get-property", "org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher", "RegisteredStatusNotifierItems"); err != nil {
		return Tray{}, err
	}
	var found Tray
	for _, item := range items {
		name, path, _ := strings.Cut(item, "/")
		if !strings.HasPrefix(name, ":") {
			continue
		}
		if path == "" {
			path = "StatusNotifierItem"
		}
		var pid []int
		if busCall(&pid, "call", "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixProcessID", "s", name) != nil || len(pid) != 1 {
			continue
		}
		actual, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid[0]))
		if err != nil || !matches(actual) {
			continue
		}
		if found.bus != "" {
			return Tray{}, fmt.Errorf("несколько меню %s", exe)
		}
		found.bus = name
		if err := busCall(&found.menu, "get-property", name, "/"+path, "org.kde.StatusNotifierItem", "Menu"); err != nil {
			return Tray{}, err
		}
	}
	if found.menu == "" {
		return Tray{}, fmt.Errorf("нет доступного меню %s", exe)
	}
	return found, nil
}

func parseAction(layout []json.RawMessage) (string, int, error) {
	var root []json.RawMessage
	var entries []variant
	if len(layout) != 2 || json.Unmarshal(layout[1], &root) != nil || len(root) != 3 || json.Unmarshal(root[2], &entries) != nil {
		return "", 0, fmt.Errorf("неизвестный формат меню")
	}
	action, id := "", 0
	for _, v := range entries {
		var fields []json.RawMessage
		var props map[string]variant
		if json.Unmarshal(v.Data, &fields) != nil || len(fields) != 3 || json.Unmarshal(fields[1], &props) != nil {
			continue
		}
		if string(props["enabled"].Data) == "false" || string(props["visible"].Data) == "false" {
			continue
		}
		var label string
		if json.Unmarshal(props["label"].Data, &label) != nil {
			continue
		}
		switch strings.TrimPrefix(strings.TrimSpace(strings.ReplaceAll(label, "&", "")), "_") {
		case "Connect", "Подключить", "Подключиться":
			label = "connect"
		case "Disconnect", "Отключить", "Отключиться":
			label = "disconnect"
		default:
			continue
		}
		if action != "" || json.Unmarshal(fields[0], &id) != nil || id <= 0 {
			return "", 0, fmt.Errorf("неоднозначное действие VPN")
		}
		action = label
	}
	if action == "" {
		return "", 0, fmt.Errorf("нет доступной команды подключения или отключения")
	}
	return action, id, nil
}

func (t Tray) Action() (string, int, error) {
	var layout []json.RawMessage
	if err := busCall(&layout, "call", t.bus, t.menu, "com.canonical.dbusmenu", "GetLayout", "iias", "0", "1", "3", "label", "enabled", "visible"); err != nil {
		return "", 0, err
	}
	return parseAction(layout)
}

func (t Tray) Set(connected bool) error {
	return t.set(connected, false)
}

// DisconnectActive distinguishes an already disconnected client from a
// successful disconnect request. A monitor must not start the former.
func (t Tray) DisconnectActive() error { return t.set(false, true) }

func (t Tray) set(connected, strict bool) error {
	want := "disconnect"
	if connected {
		want = "connect"
	}
	current, id, err := t.Action()
	if err != nil {
		return err
	}
	if current != want {
		if strict {
			return fmt.Errorf("клиент уже отключён")
		}
		return nil
	}
	return busCall(nil, "call", t.bus, t.menu, "com.canonical.dbusmenu", "Event", "isvu", strconv.Itoa(id), "clicked", "i", "0", "0")
}
