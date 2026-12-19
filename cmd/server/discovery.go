package main

import (
	"context"
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"multipassport.local/v2/internal/exits"
)

type linkInfo struct {
	Index  int    `json:"ifindex"`
	Device string `json:"ifname"`
	Info   struct {
		Kind string `json:"info_kind"`
	} `json:"linkinfo"`
	Addresses []struct {
		Local string `json:"local"`
	} `json:"addr_info"`
}

// Enumerate links, not packages. A package may provide zero or several tunnels.
func discoverExits(parent context.Context) []exitCandidate {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "ip", "-j", "-d", "addr", "show", "up").Output()
	var links []linkInfo
	if err != nil || json.Unmarshal(raw, &links) != nil {
		return []exitCandidate{}
	}
	owners, ownerErr := exits.ReadOwners(ctx)
	rows := candidates(links, owners, exits.Profiles(ctx))
	for i := range rows {
		row := &rows[i]
		if row.Unit != "" && row.Kind == "auto" {
			out, _ := exec.CommandContext(ctx, "systemctl", "show", "--property=Description", "--value", "--", row.Unit).Output()
			if name := strings.TrimSpace(string(out)); name != "" && name != row.Unit && utf8.RuneCountInString(name) <= 80 && !strings.ContainsAny(name, "\r\n") {
				row.Name = displayName(name, row.Device, row.Name)
			}
			// The initial policy must not inherit accidental VPN nesting from Linux.
			row.Physical = true
			row.DirectVerified = exits.DirectOwner(ctx, row.Unit)
		} else if ownerErr != nil && row.Tunnel == "tun" && row.Kind == "manual" {
			row.Warning = ownerErr.Error()
		}
	}
	return rows
}

// Prefer a descriptive network profile over the technical service title.
func displayName(description, device, fallback string) string {
	if strings.HasSuffix(fallback, " ("+device+")") {
		return strings.TrimSuffix(fallback, " ("+device+")")
	}
	if strings.HasPrefix(description, "LSB:") {
		return fallback
	}
	if i := strings.Index(description, " ("); i > 0 && strings.HasSuffix(description, ")") {
		description = description[:i]
	}
	for _, suffix := range []string{" VPN daemon", " daemon", " Service", " service"} {
		description = strings.TrimSuffix(description, suffix)
	}
	if description == "" {
		return fallback
	}
	return description
}

func candidates(links []linkInfo, owners []exits.TunnelOwner, profiles map[string]exits.TunnelProfile) []exitCandidate {
	rows := []exitCandidate{}
	counts := map[string]int{}
	for _, l := range links {
		if !tunnelName.MatchString(l.Device) || !slices.Contains([]string{"tun", "wireguard", "amneziawg", "xfrm", "vti", "ipip", "gre", "vti6", "sit", "ip6tnl", "bareudp", "ppp"}, l.Info.Kind) {
			continue
		}
		row := exitCandidate{Kind: "manual", Name: l.Device, Device: l.Device, Tunnel: l.Info.Kind}
		for _, addr := range l.Addresses {
			if unicast4(addr.Local) {
				row.Address = addr.Local
				break
			}
		}
		p := profiles[l.Device]
		if p.Name != "" && utf8.RuneCountInString(p.Name) <= 80 {
			row.Name = p.Name
		}
		if p.UUID != "" {
			row.AutoLink = "nm:" + p.UUID
		}
		for _, owner := range owners {
			if owner.Device == l.Device && owner.Index == l.Index && l.Index > 0 {
				row.Unit = owner.Unit
				row.AutoLink = "unit:" + owner.Unit
				if row.Name == l.Device {
					row.Name = strings.TrimSuffix(owner.Unit, ".service")
				}
				break
			}
		}
		counts[row.AutoLink]++
		rows = append(rows, row)
	}
	for i := range rows {
		r := &rows[i]
		if r.AutoLink == "" {
			continue
		}
		if counts[r.AutoLink] != 1 {
			r.Warning = "Несколько туннелей с одним владельцем. Выберите имя интерфейса или IPv4."
			r.AutoLink = ""
			r.Name += " · " + r.Device
		} else {
			r.Kind = "auto"
		}
	}
	return rows
}
