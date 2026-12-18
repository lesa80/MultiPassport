package main

import (
	"context"
	"fmt"

	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/panel"
)

func servePanel(ctx context.Context, c device.Client) error {
	return panel.Serve(ctx, c, func(url string) { fmt.Println(url) })
}
