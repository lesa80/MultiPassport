//go:build darwin && cgo

package device

/*
#cgo LDFLAGS: -framework Foundation -framework Security
#include <stdlib.h>
char *mpSignedApp(int pid, long long observed);
*/
import "C"
import (
	"encoding/json"
	"time"
	"unsafe"
)

// SignedApp resolves only the socket owner. No PID or filesystem path is sent.
func SignedApp(pid int, observed time.Time) *AppIdentity {
	if pid <= 0 || pid > 1<<31-1 {
		return nil
	}
	raw := C.mpSignedApp(C.int(pid), C.longlong(observed.UnixMicro()))
	if raw == nil {
		return nil
	}
	defer C.free(unsafe.Pointer(raw))
	var id AppIdentity
	if json.Unmarshal([]byte(C.GoString(raw)), &id) != nil {
		return nil
	}
	if !AppName.MatchString(id.Label) {
		id.Label = ""
	}
	if !id.Valid() {
		return nil
	}
	return &id
}
