package main

import (
	"context"
	"encoding/json"
	"io"
	"os"

	"multipassport.local/v2/internal/checks"
	"multipassport.local/v2/internal/device"
)

func syncRuntime(ctx context.Context, c device.Client, s device.Session, dir string) error {
	var report device.Runtime
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&report); err != nil {
		return err
	}
	return checks.Sync(ctx, c, s, dir, report)
}
