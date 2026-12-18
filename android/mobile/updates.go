package mobile

import (
	"encoding/json"

	"multipassport.local/v2/internal/clientupdate"
)

// CheckUpdates returns display text and an optional release page, even before pairing.
func CheckUpdates(pilot bool, build int) string {
	channel := "android"
	if pilot {
		channel = "android-pilot"
	}
	data, _ := json.Marshal(clientupdate.Check(channel, build))
	return string(data)
}
