package exits

// Report the availability of the configured path, not an Internet test.
func (c Config) OutletState(group string, states []State, paused map[string]int64) string {
	result := "unavailable"
	for _, key := range c.Groups[group] {
		id, _ := c.target(key, nil)
		if !c.chainActive(key, c.Exits[id]) {
			continue
		}
		for _, s := range states {
			if s.ID != id || s.Error != "" || len(s.Devices) == 0 {
				continue
			}
			if paused[id] > 0 {
				result = "paused"
				continue
			}
			return "ready"
		}
	}
	return result
}
