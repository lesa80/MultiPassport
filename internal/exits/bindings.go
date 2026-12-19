package exits

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Keep only a stable identity in the profile. Interface names and IPv4
// addresses are properties of the current instance, never fallback keys.
type TunnelOwner struct {
	Streams []string `json:"streams,omitempty"`
	Device  string   `json:"device"`
	Index   int      `json:"index"`
	Unit    string   `json:"unit"`
}
type TunnelProfile struct{ UUID, Name string }

var unitName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,116}\.service$`)
var profileID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validBinding(id string) bool {
	kind, key, _ := strings.Cut(id, ":")
	return kind == "unit" && unitName.MatchString(key) || kind == "nm" && profileID.MatchString(key)
}

func ReadOwners(ctx context.Context) ([]TunnelOwner, error) {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	path := fmt.Sprintf("/run/multipassport-links-%d.sock", os.Getuid())
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, errors.New("помощник обнаружения туннелей недоступен")
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	conn.SetDeadline(end)
	var rows []TunnelOwner
	if err = json.NewDecoder(io.LimitReader(conn, 65536)).Decode(&rows); err != nil {
		return nil, errors.New("не удалось определить владельца туннеля")
	}
	return rows, nil
}

func Profiles(ctx context.Context) map[string]TunnelProfile {
	cmd := exec.CommandContext(ctx, "nmcli", "-t", "--escape", "no", "-f", "DEVICE,UUID,TYPE,FILENAME,NAME", "connection", "show", "--active")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, _ := cmd.Output()
	return parseProfiles(string(out))
}
func parseProfiles(raw string) map[string]TunnelProfile {
	result := map[string]TunnelProfile{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.SplitN(line, ":", 5)
		if len(f) != 5 || f[0] == "" || !profileID.MatchString(f[1]) || f[2] == "vpn" {
			continue
		}
		// NetworkManager also synthesizes short-lived profiles for external TUNs.
		id := ""
		if strings.HasPrefix(f[3], "/etc/NetworkManager/system-connections/") || strings.HasPrefix(f[3], "/usr/lib/NetworkManager/system-connections/") {
			id = f[1]
		}
		result[f[0]] = TunnelProfile{UUID: id, Name: f[4]}
	}
	return result
}

func ownerDevice(unit string, rows []TunnelOwner, all []Link) (string, error) {
	match := ""
	for _, row := range rows {
		if row.Unit != unit {
			continue
		}
		if match != "" {
			return "", errors.New("службе принадлежат несколько туннелей, выберите интерфейс вручную")
		}
		for _, l := range all {
			if !l.Physical && l.Device == row.Device && row.Index > 0 && row.Index == l.Index {
				match = l.Device
			}
		}
		if match == "" {
			return "", errNoDevice
		}
	}
	if match == "" {
		return "", errNoDevice
	}
	return match, nil
}

func autoDevice(ctx context.Context, id string, all []Link) (string, error) {
	if !validBinding(id) {
		return "", errors.New("неверный идентификатор подключения")
	}
	kind, key, _ := strings.Cut(id, ":")
	if kind == "unit" {
		rows, err := ReadOwners(ctx)
		if err != nil {
			return "", err
		}
		return ownerDevice(key, rows, all)
	}
	match := ""
	for device, p := range Profiles(ctx) {
		if p.UUID != key {
			continue
		}
		if match != "" {
			return "", errors.New("несколько интерфейсов одного профиля")
		}
		match = device
	}
	if match == "" {
		return "", errNoDevice
	}
	return match, nil
}

// Offer a physical parent only when the service's sockets prove that path.
func DirectOwner(ctx context.Context, unit string) bool {
	if !unitName.MatchString(unit) {
		return false
	}
	all, err := links(ctx)
	if err != nil {
		return false
	}
	parents, err := selectLinks(Exit{Type: "physical"}, all)
	if err != nil {
		return false
	}
	_, err = (Exit{Service: unit}).checkUnderlay(ctx, parents, all, true, "")
	return err == nil
}
