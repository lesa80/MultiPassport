//go:build darwin && !cgo

package device

func physicalKind(string) string { return "" }
