package main

import (
	"errors"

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

var udpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

func flowPID(from, to netip.AddrPort, udp bool) uint32 {
	family := uintptr(windows.AF_INET)
	if from.Addr().Is6() {
		family = windows.AF_INET6
	}
	proc, class := tcpTable, uintptr(5)
	if udp {
		proc, class = udpTable, 1
	}
	size := uint32(16384)
	for i := 0; i < 4 && size >= 4 && size <= 16<<20; i++ {
		buf := make([]byte, size)
		rc, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		if rc == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if rc != 0 {
			return 0
		}
		return tablePID(buf, from, to, udp)
	}
	return 0
}
func tunnelOwner(udp bool) func(string, string) device.Process {
	return func(src, dst string) device.Process {
		a, ea := netip.ParseAddrPort(src)
		b, eb := netip.ParseAddrPort(dst)
		if ea != nil || eb != nil {
			return device.Process{}
		}
		return device.Process{Name: processName(a, b, udp)}
	}
}
func owner(from, to netip.AddrPort) string {
	if !from.Addr().IsLoopback() || from.Addr() != to.Addr() {
		return ""
	}
	return processName(from, to, false)
}
func processName(from, to netip.AddrPort, udp bool) string {
	pid := flowPID(from, to, udp)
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
	if windows.QueryFullProcessImageName(h, 0, &path[0], &l) != nil || flowPID(from, to, udp) != pid {
		return ""
	}
	name := filepath.Base(windows.UTF16ToString(path[:l]))
	if !device.AppName.MatchString(name) {
		return ""
	}
	return name
}
