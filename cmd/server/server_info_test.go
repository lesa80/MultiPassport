package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"multipassport.local/v2/internal/device"
)

func TestServerInfo(t *testing.T) {
	c := registeredConsole(t)
	yes := true
	want := serverInfo{Name: "Мой сервер", External: "203.0.113.10:9999"}
	if _, err := c.updateInfo(serverInfo{Name: "Bad", External: "192.168.1.1:8080"}); err == nil {
		t.Fatal("accepted LAN as external")
	}
	if _, err := c.updateInfo(want); err != nil {
		t.Fatal(err)
	}
	for _, q := range []clientChange{
		{Action: "create", Label: "Local"},
		{Action: "create", Label: "Both", External: &yes},
		{Action: "create", Label: "Remote", External: &yes, ExternalOnly: &yes},
	} {
		if _, err := c.manageClient(q); err != nil {
			t.Fatal(err)
		}
	}
	want.Name = "Другая сеть"
	want.External = "203.0.113.14:8080"
	if _, err := c.updateInfo(want); err != nil {
		t.Fatal(err)
	}
	if len(c.clients.invites) != 1 {
		t.Fatal("stale invitations")
	}
	reg, _, err := loadClients(c.path, c.cfg, nil, nil, c.clients.primary, false)
	if err != nil || reg.info != want {
		t.Fatalf("load %v %v", reg, err)
	}
	for label, r := range reg.records {
		w := httptest.NewRecorder()
		c.advertise(w, r)
		var v device.ServerInfo
		data, err := base64.RawURLEncoding.DecodeString(w.Header().Get(device.ServerInfoHeader))
		if err != nil || json.Unmarshal(data, &v) != nil || v.Name != want.Name {
			t.Fatal(label)
		}
		got := v.Addresses
		if label == "Both" && len(got) != 2 || label != "Both" && len(got) != 1 || label != "Remote" && got[0] != r.Listen || label != "Local" && got[len(got)-1] != want.External {
			t.Fatal(label, got)
		}
	}
}
