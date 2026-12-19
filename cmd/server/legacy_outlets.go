package main

import (
	"fmt"

	"multipassport.local/v2/internal/exits"
)

// Compatibility with rc.3 drafts and profiles. Discovery never calls these adapters.
func (q exitEdit) bindLegacy(e exits.Exit, physical string, adding bool) (exits.Exit, error) {
	invalid := func() (exits.Exit, error) {
		return exits.Exit{}, fmt.Errorf("проверьте тип VPN, интерфейс и IPv4")
	}
	if e.AutoLink != "" || adding && physical == "" {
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

	default:
		return invalid()
	}
	return e, nil
}
