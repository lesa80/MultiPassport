//go:build darwin && cgo

package device

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <stdlib.h>
#include "physical.h"
*/
import "C"
import "unsafe"

func physicalKind(name string) string {
	n := C.CString(name)
	defer C.free(unsafe.Pointer(n))
	switch C.mpPhysicalKind(n) {
	case 1:
		return "wifi"
	case 2:
		return "ethernet"
	}
	return ""
}
