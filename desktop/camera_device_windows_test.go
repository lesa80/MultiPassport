//go:build windows && cgo

package main

import (
	"context"
	"testing"
	"time"
)

// The child only enumerates devices. No camera is activated by this test.
func TestWindowsCameraList(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	names, err := listCameras(ctx)
	if err != nil {
		t.Skipf("camera enumeration unavailable: %v", err)
	}
	t.Logf("video sources: %d", len(names))
	if len(names) > 0 {
		t.Logf("preferred index: %d", preferredCamera(names))
	}
}
