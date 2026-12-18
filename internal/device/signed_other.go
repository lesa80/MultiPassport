//go:build !darwin || !cgo

package device

import "time"

func SignedApp(pid int, observed time.Time) *AppIdentity { return nil }
