package vpn

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Local identity only. No API or portable exit may supply a launch command.
type Desktop struct{ Unit, Launcher, Binary string }

var serviceName = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.@-]*[.]service$")
var execPath = regexp.MustCompile("^[a-zA-Z0-9_./+-]+$")
var noClient = errors.New("нет однозначной привязки службы к установленному VPN-клиенту")

func readCommand(cmd string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cmd, args...).Output()
	return strings.TrimSpace(string(out)), err
}

// Resolve only system-installed applications. A launcher with parameters,
// environment substitutions or a shell command is never interpreted.
func desktopExec(raw string) string {
	entry, app, net := false, false, false
	result := ""
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			entry = line == "[Desktop Entry]"
			continue
		}
		if !entry {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "Type":
			app = v == "Application"
		case "Categories":
			net = strings.Contains(";"+v+";", ";Network;")
		case "Exec":
			f := strings.Fields(v)
			if result != "" || len(f) == 0 || len(f) > 2 || len(f) == 2 && f[1] != "%u" && f[1] != "%U" || !execPath.MatchString(f[0]) {
				return ""
			}
			result = f[0]
		}
	}
	if !app || !net || filepath.Clean(result) != result || strings.Contains(result, "/") && !filepath.IsAbs(result) {
		return ""
	}
	return result
}

func trusted(path string, executable bool) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	for p := path; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode()&022 != 0 || st.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if p == path && (!st.Mode().IsRegular() || executable && st.Mode()&0111 == 0) {
			return false
		}
		if p == "/" {
			return true
		}
	}
}

func localBin(raw string) string {
	token, _, ok := strings.Cut(strings.TrimPrefix(raw, "{ path="), " ;")
	if !ok || !strings.HasPrefix(raw, "{ path=") || strings.Count(raw, "{ path=") != 1 || !execPath.MatchString(token) || filepath.Clean(token) != token {
		return ""
	}
	parts := strings.Split(token, "/")
	if len(parts) != 5 || parts[1] != "opt" || parts[3] != "bin" {
		return ""
	}
	return filepath.Dir(token)
}

type installation struct {
	launcher string
	matches  func(string) bool
}

func installed(unit string) (installation, error) {
	if !serviceName.MatchString(unit) {
		return installation{}, noClient
	}
	path, err := readCommand("systemctl", "show", "--property=FragmentPath", "--value", "--", unit)
	if err != nil || !trusted(path, false) {
		return installation{}, noClient
	}
	var paths map[string]bool
	var bin string
	var files []string
	switch path {
	case "/usr/lib/systemd/system/" + unit, "/lib/systemd/system/" + unit:
		owner, err := readCommand("dpkg-query", "-S", path)
		pkg, file, ok := strings.Cut(owner, ": ")
		if err != nil || !ok || file != path || !regexp.MustCompile("^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$").MatchString(pkg) {
			return installation{}, noClient
		}
		list, err := readCommand("dpkg-query", "-L", pkg)
		if err != nil {
			return installation{}, noClient
		}
		paths, err = packagePaths(list, path)
		if err != nil {
			return installation{}, err
		}
		for p := range paths {
			if filepath.Dir(p) == "/usr/share/applications" && strings.HasSuffix(p, ".desktop") {
				files = append(files, p)
			}
		}
	case "/etc/systemd/system/" + unit:
		raw, err := readCommand("systemctl", "show", "--property=ExecStart", "--value", "--", unit)
		bin = localBin(raw)
		if err != nil || bin == "" || !trusted(strings.Split(strings.TrimPrefix(raw, "{ path="), " ;")[0], true) {
			return installation{}, noClient
		}
		files, _ = filepath.Glob("/usr/share/applications/*.desktop")
	default:
		return installation{}, noClient
	}
	launch := ""
	for _, file := range files {
		if !trusted(file, false) {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		name := desktopExec(string(raw))
		if name == "" {
			continue
		}
		if !filepath.IsAbs(name) {
			if bin != "" {
				name = filepath.Join(bin, name)
			} else {
				name = filepath.Join("/usr/bin", name)
			}
		}
		if bin != "" && filepath.Dir(name) != bin || bin == "" && !paths[name] || !trusted(name, true) {
			continue
		}
		if launch != "" && launch != name {
			return installation{}, noClient
		}
		launch = name
	}
	if launch == "" {
		return installation{}, noClient
	}
	return installation{launch, func(actual string) bool {
		return trusted(actual, true) && (bin != "" && actual == launch || bin == "" && paths[actual])
	}}, nil
}

func Discover(unit string) (Desktop, Tray, error) {
	i, err := installed(unit)
	if err != nil {
		return Desktop{}, Tray{}, err
	}
	t, err := find(unit, i.matches)
	if err != nil {
		return Desktop{}, Tray{}, err
	}
	return Desktop{unit, i.launcher, t.exe}, t, nil
}

func (d Desktop) Valid() bool {
	i, err := installed(d.Unit)
	return err == nil && i.launcher == d.Launcher && i.matches(d.Binary)
}

func (d Desktop) Running() bool {
	paths, _ := filepath.Glob("/proc/[0-9]*/exe")
	for _, p := range paths {
		if actual, err := os.Readlink(p); err == nil && strings.TrimSuffix(actual, " (deleted)") == d.Binary {
			return true
		}
	}
	return false
}

func graphical() bool {
	s, err := readCommand("systemctl", "--user", "is-active", "graphical-session.target")
	if err != nil || s != "active" {
		return false
	}
	var ready bool
	return busCall(&ready, "get-property", "org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher", "IsStatusNotifierHostRegistered") == nil && ready
}

func (d Desktop) Start() error {
	if !d.Valid() || !graphical() || d.Running() {
		return errors.New("проверьте рабочий стол, привязку и состояние клиента")
	}
	name := d.scope()
	_, err := readCommand("systemd-run", "--user", "--quiet", "--collect", "--service-type=exec", "--unit="+name, "--property=PartOf=graphical-session.target", "--", d.Launcher)
	if err != nil {
		return errors.New("не удалось запустить приложение в рабочем столе")
	}
	return nil
}

func DesktopReady() bool { return graphical() }

func (d Desktop) scope() string {
	return fmt.Sprintf("multipassport-client-%x.service", sha256.Sum256([]byte(d.Unit)))
}

func (d Desktop) Owned() bool {
	pid, err := readCommand("systemctl", "--user", "show", "-p", "MainPID", "--value", d.scope())
	if err != nil || !regexp.MustCompile("^[1-9][0-9]*$").MatchString(pid) {
		return false
	}
	actual, err := os.Readlink("/proc/" + pid + "/exe")
	return err == nil && actual == d.Binary
}

func (d Desktop) RestartOwned() error {
	if !d.Valid() || !graphical() || !d.Owned() {
		return errors.New("клиент запущен вне MultiPassport")
	}
	_, err := readCommand("systemctl", "--user", "--no-block", "try-restart", d.scope())
	if err != nil {
		return errors.New("перезапуск клиента не подтверждён")
	}
	return nil
}

func Legacy(unit, binary string) (Desktop, error) {
	i, err := installed(unit)
	if err != nil || !i.matches(binary) || filepath.Base(i.launcher) != filepath.Base(binary) {
		return Desktop{}, noClient
	}
	return Desktop{unit, i.launcher, binary}, nil
}
