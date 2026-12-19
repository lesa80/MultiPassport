package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"multipassport.local/v2/internal/exits"
)

// Only these bindings cross the editor boundary. Service names, verification
// policy and executable paths come from the server, never from a request.
type exitEdit struct {
	Action  string `json:"action"`
	Kind    string `json:"kind,omitempty"`
	Device  string `json:"device,omitempty"`
	Address string `json:"address,omitempty"`
	Peer    string `json:"peer,omitempty"`
}

type exitCandidate struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Device  string `json:"device,omitempty"`
	Address string `json:"address,omitempty"`
	Peer    string `json:"peer,omitempty"`
}

var amneziaDevice = regexp.MustCompile(`^amn[0-9]+$`)
var tunnelName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
var exitID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

func unicast4(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast()
}

func discoverExits(ctx context.Context) []exitCandidate {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	read := func(name string, args ...string) string {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		data, _ := cmd.Output()
		return string(data)
	}
	units := read("systemctl", "list-unit-files", "--no-legend", "--no-pager", "ngatetun.service", "AmneziaVPN.service", "sota-connect.service")
	links := read("ip", "-j", "-d", "link", "show", "up")
	addresses := read("ip", "-j", "-4", "addr", "show", "up")
	nm := read("nmcli", "-t", "--escape", "no", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status")
	peer := ""
	if strings.Contains(units, "AmneziaVPN.service") {
		line := read("journalctl", "-b", "-u", "AmneziaVPN.service", "-g", "Configuring peer .* via ", "-n", "1", "-o", "cat", "--no-pager")
		if _, v, ok := strings.Cut(strings.TrimSpace(line), " via "); ok && unicast4(v) {
			peer = v
		}
	}
	return candidates(units, links, addresses, nm, peer)
}

func candidates(units, links, addresses, nm, peer string) []exitCandidate {
	installed := map[string]bool{}
	for _, line := range strings.Split(units, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			installed[fields[0]] = true
		}
	}
	presets := []exitCandidate{
		{Kind: "ngate", Name: "NGate"},
		{Kind: "amnezia", Name: "Amnezia", Peer: peer},
		{Kind: "sota", Name: "SOTA"},
	}
	found := []bool{installed["ngatetun.service"], installed["AmneziaVPN.service"], installed["sota-connect.service"]}
	var devices []struct {
		IfName   string
		LinkInfo struct {
			Kind string `json:"info_kind"`
		}
	}
	var ips []struct {
		IfName    string
		Addresses []struct{ Local string } `json:"addr_info"`
	}
	_ = json.Unmarshal([]byte(links), &devices)
	_ = json.Unmarshal([]byte(addresses), &ips)
	addr := map[string]string{}
	for _, dev := range ips {
		for _, a := range dev.Addresses {
			if unicast4(a.Local) {
				addr[dev.IfName] = a.Local
				break
			}
		}
	}
	connections := strings.Split(nm, "\n")
	other := []exitCandidate{}
	for _, dev := range devices {
		name := dev.IfName
		if !tunnelName.MatchString(name) || !slices.Contains([]string{"tun", "wireguard", "amneziawg", "xfrm", "vti", "ipip", "gre"}, dev.LinkInfo.Kind) {
			continue
		}
		index := -1
		switch {
		case slices.Contains(connections, name+":tun:connected:"+strings.ReplaceAll(exits.NGateConnection, "{device}", name)):
			index = 0
		case (dev.LinkInfo.Kind == "amneziawg" || amneziaDevice.MatchString(name) && dev.LinkInfo.Kind == "tun") && found[1]:
			index = 1
		case found[2] && dev.LinkInfo.Kind == "tun" && addr[name] != "" &&
			slices.Contains(connections, name+":tun:connected:SOTA"):
			index = 2
		}
		if index >= 0 {
			if presets[index].Device != "" {
				other = append(other, exitCandidate{Kind: "manual", Name: name, Device: name, Address: addr[name]})
				continue
			}
			if index == 2 {
				presets[index].Address = addr[name]
			}
			found[index] = true
			presets[index].Device = name
			continue
		}
		other = append(other, exitCandidate{Kind: "manual", Name: name, Device: name, Address: addr[name]})
	}
	result := []exitCandidate{}
	for i, v := range presets {
		if found[i] {
			result = append(result, v)
		}
	}
	return append(result, other...)
}

func (q exitEdit) bind(e exits.Exit, physical string, adding bool) (exits.Exit, error) {
	if adding {
		e = exits.Exit{Type: "vpn", Transport: physical}
	}
	invalid := func() (exits.Exit, error) {
		return exits.Exit{}, fmt.Errorf("проверьте тип VPN, интерфейс и IPv4")
	}
	if e.Type != "vpn" || e.HTTPProxy != "" {
		return invalid()
	}
	switch q.Kind {
	case "ngate":
		if !adding || q.Device+q.Address+q.Peer != "" {
			return invalid()
		}
		e.Service = "ngatetun.service"
		e.NMConnection = exits.NGateConnection
		e.GatewayClient = exits.NGateClient
	case "amnezia":
		if !unicast4(q.Peer) || q.Address != "" || !tunnelName.MatchString(q.Device) || q.Device == "lo" {
			return invalid()
		}
		if adding {
			e.Service = "AmneziaVPN.service"
			e.TrayExecutable = "/opt/AmneziaVPN/bin/AmneziaVPN"
			e.VerifyPeerLog = true
		} else if e.Service != "AmneziaVPN.service" || !e.VerifyPeerLog || e.Device == "" {
			return invalid()
		}
		e.Device, e.Peer = q.Device, q.Peer
	case "sota":
		if !unicast4(q.Address) || q.Device+q.Peer != "" {
			return invalid()
		}
		if adding {
			e.Service = "sota-connect.service"
			e.TrayExecutable = "/usr/lib/sota-connect/sotavpn"
		} else if e.Service != "sota-connect.service" || e.Address == "" {
			return invalid()
		}
		e.Address = q.Address
	case "manual":
		byName := tunnelName.MatchString(q.Device) && q.Device != "lo" && q.Address == ""
		byIP := q.Device == "" && unicast4(q.Address)
		if e.Service != "" || e.Transport != "" && !adding || q.Peer != "" || !(byName || byIP) {
			return invalid()
		}
		// No claim about an unmanaged tunnel's upstream. It forms its own chain.
		e.Transport = ""
		e.Device, e.Address = q.Device, q.Address
	default:
		return invalid()
	}
	if adding && q.Kind != "manual" && physical == "" {
		return exits.Exit{}, fmt.Errorf("нет физического выхода")
	}
	return e, nil
}

func (c *console) editExits(cfg exits.Config, ch *changes) error {
	if len(ch.ExitEdits) == 0 {
		return nil
	}
	if ch.Routing == nil {
		return fmt.Errorf("для изменения выходов нужен черновик маршрутизации")
	}
	physical := ""
	for id, e := range cfg.Exits {
		if e.Type == "physical" && (physical == "" || id < physical) {
			physical = id
		}
	}
	for id, q := range ch.ExitEdits {
		old, exists := cfg.Exits[id]
		if q.Action == "remove" {
			if !exists || old.Type != "vpn" || id == c.peerID || old.GatewayHost != "" {
				return fmt.Errorf("нельзя удалить системный или управляемый выход %s", id)
			}
			delete(cfg.Exits, id)
			continue
		}
		adding := q.Action == "add"
		invalidID := !exitID.MatchString(id) || id == "constructor" || id == "prototype" || id == "auto"
		if (!adding && q.Action != "update") || adding == exists || (adding && invalidID) || id == c.peerID {
			return fmt.Errorf("нельзя изменить выход %s", id)
		}
		if adding && ch.Probes[id] == "" {
			return fmt.Errorf("укажите контрольный сайт")
		}
		e, err := q.bind(old, physical, adding)
		if err != nil {
			return fmt.Errorf("%s — %w", id, err)
		}
		cfg.Exits[id] = e
	}
	if len(cfg.Exits) > 128 && len(cfg.Exits) > len(c.cfg.Exits) {
		return fmt.Errorf("слишком много выходов")
	}
	for id, q := range ch.ExitEdits {
		e := cfg.Exits[id]
		for other, v := range cfg.Exits {
			if id == other {
				continue
			}
			if q.Action == "remove" {
				if v.Transport == id {
					return fmt.Errorf("выход используется как транспорт для %s", other)
				}
				continue
			}
			if e.Device != "" && e.Device == v.Device ||
				e.Address != "" && e.Address == v.Address ||
				e.NMConnection != "" && e.NMConnection == v.NMConnection ||
				e.Service != "" && e.Service == v.Service {
				return fmt.Errorf("туннель уже используется выходом %s", other)
			}
		}
	}
	return nil
}
