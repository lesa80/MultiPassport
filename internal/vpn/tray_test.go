package vpn

import (
	"encoding/json"
	"testing"
)

func TestTrayCommands(t *testing.T) {
	const unavailable = `{"data":[13,{"label":{"data":"Connect"},"enabled":{"data":false}},[]]}`
	const connect = `{"data":[99,{"label":{"data":"Подключиться"}},[]]}`
	const disconnect = `{"data":[43,{"label":{"data":"Disconnect"}},[]]}`
	for _, tc := range []struct {
		items, action string
		id            int
	}{
		{unavailable + "," + disconnect, "disconnect", 43},
		{connect, "connect", 99},
		{unavailable, "", 0},
		{connect + "," + disconnect, "", 0},
		{`{"data":[7,{"label":{"data":"Quit"}},[]]}`, "", 0},
	} {
		var layout []json.RawMessage
		if err := json.Unmarshal([]byte(`[1,[0,{},[`+tc.items+`]]]`), &layout); err != nil {
			t.Fatal(err)
		}
		action, id, err := parseAction(layout)
		if action != tc.action || id != tc.id || (err != nil) != (tc.id == 0) {
			t.Fatalf("%s: %s %d %v", tc.items, action, id, err)
		}
	}
}
