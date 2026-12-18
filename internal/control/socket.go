package control

import (
	"fmt"
	"os"
	"path/filepath"
)

func Socket() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	return filepath.Join(dir, "multipassport2", "proxy.sock")
}
