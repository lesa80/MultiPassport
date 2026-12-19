package main

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"multipassport.local/v2/internal/device"
)

type vault struct{}

func protect(data []byte, decrypt bool) ([]byte, error) {
	if len(data) == 0 || len(data) > 1<<20 {
		return nil, errors.New("неверный размер удостоверения")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var err error
	if decrypt {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	runtime.KeepAlive(data)
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := unsafe.Slice(out.Data, out.Size)
	defer clear(buf)
	return append([]byte(nil), buf...), nil
}
func (vault) Seal(data []byte) ([]byte, error)   { return protect(data, false) }
func (vault) Unseal(data []byte) ([]byte, error) { return protect(data, true) }

var tcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// Match the established client half of the exact IPv4 loopback tuple.
// MIB_TCPTABLE_OWNER_PID has a count followed by 24-byte rows.
func socketPID(from, to netip.AddrPort) uint32 {
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	to = netip.AddrPortFrom(to.Addr().Unmap(), to.Port())
	if !from.Addr().Is4() || from.Addr() != to.Addr() || !from.Addr().IsLoopback() {
		return 0
	}
	size := uint32(16384)
	for tries := 0; tries < 4 && size >= 4 && size <= 16<<20; tries++ {
		b := make([]byte, size)
		const tableOwnerPIDAll = 5
		rc, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, tableOwnerPIDAll, 0)
		if rc == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if rc != 0 {
			return 0
		}
		n := int(binary.LittleEndian.Uint32(b))
		if n > (len(b)-4)/24 {
			return 0
		}
		for i := 0; i < n; i++ {
			r := b[4+i*24:]
			field := binary.LittleEndian.Uint32
			if field(r) == 5 && netip.AddrFrom4([4]byte(r[4:8])) == from.Addr() && bits.ReverseBytes16(uint16(field(r[8:]))) == from.Port() &&
				netip.AddrFrom4([4]byte(r[12:16])) == to.Addr() && bits.ReverseBytes16(uint16(field(r[16:]))) == to.Port() {
				return field(r[20:])
			}
		}
		break
	}
	return 0
}

func owner(from, to netip.AddrPort) string {
	pid := socketPID(from, to)
	if pid == 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		return ""
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		return ""
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !u.User.Sid.Equals(me.User.Sid) {
		return ""
	}
	path := make([]uint16, 32768)
	l := uint32(len(path))
	if windows.QueryFullProcessImageName(h, 0, &path[0], &l) != nil || socketPID(from, to) != pid {
		return ""
	}
	name := filepath.Base(windows.UTF16ToString(path[:l]))
	if !device.AppName.MatchString(name) {
		return ""
	}
	return name
}
