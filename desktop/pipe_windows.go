package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"runtime"
	"strconv"
	"time"
	"unsafe"
)

type shellInfo struct {
	Size, Mask                        uint32
	Window                            uintptr
	Verb, File, Parameters, Directory *uint16
	Show                              int32
	Instance, IDList                  uintptr
	Class                             *uint16
	Key                               uintptr
	Hotkey                            uint32
	Icon                              uintptr
	Process                           windows.Handle
}

func elevate(args string) (windows.Handle, error) {
	path, e := os.Executable()
	if e != nil {
		return 0, e
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if e = windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); e == nil {
		defer windows.CoUninitialize()
	}
	info := shellInfo{Mask: 0x40 | 0x100, Verb: windows.StringToUTF16Ptr("runas"), File: windows.StringToUTF16Ptr(path), Parameters: windows.StringToUTF16Ptr(args)}
	info.Size = uint32(unsafe.Sizeof(info))
	proc := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	ok, _, err := proc.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 || info.Process == 0 {
		return 0, fmt.Errorf("Windows не разрешила запуск помощника TUN: %w", err)
	}
	return info.Process, nil
}

func pipeName(id string) *uint16 { return windows.StringToUTF16Ptr("\\\\.\\pipe\\MultiPassport-" + id) }

// Both ends check the other process. No credentials, domains, routes or
// commands pass over this local, single-instance channel, only IP packets.
func launchTunnel(ctx context.Context, scope string, ipv6 bool) (*os.File, error) {
	var key [24]byte
	rand.Read(key[:])
	id := hex.EncodeToString(key[:])
	h, e := windows.CreateNamedPipe(pipeName(id), windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED, windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 1<<20, 1<<20, 0, nil)
	if e != nil {
		return nil, e
	}
	defer func() {
		if h != 0 {
			windows.CloseHandle(h)
		}
	}()
	proc, e := elevate(fmt.Sprintf("--tun-worker %d %s %s %t", os.Getpid(), id, scope, ipv6))
	if e != nil {
		return nil, e
	}
	defer windows.CloseHandle(proc)
	pid, e := windows.GetProcessId(proc)
	if e != nil {
		return nil, e
	}
	ev, e := windows.CreateEvent(nil, 1, 0, nil)
	if e != nil {
		return nil, e
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	e = windows.ConnectNamedPipe(h, ov)
	if e == windows.ERROR_IO_PENDING {
		var n uint32
		limit := time.Now().Add(15 * time.Second)
		for {
			status, err := windows.WaitForSingleObject(ev, 150)
			if status == windows.WAIT_OBJECT_0 && err == nil {
				e = windows.GetOverlappedResult(h, ov, &n, true)
				break
			}
			done, _ := windows.WaitForSingleObject(proc, 0)
			if err != nil || ctx.Err() != nil || time.Now().After(limit) || done == windows.WAIT_OBJECT_0 {
				windows.CancelIoEx(h, ov)
				windows.GetOverlappedResult(h, ov, &n, true)
				return nil, errors.New("Помощник TUN не подключился")
			}
		}
	}
	if e != nil && e != windows.ERROR_PIPE_CONNECTED {
		return nil, e
	}
	var peer uint32
	if windows.GetNamedPipeClientProcessId(h, &peer) != nil || peer != pid {
		return nil, errors.New("Не удалось проверить помощник TUN")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	f := os.NewFile(uintptr(h), "multipassport-packets")
	h = 0
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	f.SetReadDeadline(time.Now().Add(30 * time.Second))
	var b [1]byte
	_, e = io.ReadFull(f, b[:])
	f.SetReadDeadline(time.Time{})
	if e != nil || b[0] != 1 {
		f.Close()
		return nil, errors.New("Windows не создала туннель. Проверьте доступность Wintun и отсутствие другого адаптера MultiPassport.")
	}
	return f, nil
}
func worker(args []string) error {
	if len(args) != 4 || !windows.GetCurrentProcessToken().IsElevated() {
		return os.ErrPermission
	}
	pid, e := strconv.ParseUint(args[0], 10, 32)
	if e != nil || pid == 0 {
		return os.ErrInvalid
	}
	raw, e := hex.DecodeString(args[1])
	if e != nil || len(raw) != 24 {
		return os.ErrInvalid
	}
	if args[2] != "full" && args[2] != "scoped" {
		return os.ErrInvalid
	}
	ipv6, e := strconv.ParseBool(args[3])
	if e != nil {
		return e
	}
	h, e := windows.CreateFile(pipeName(args[1]), windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION|windows.FILE_FLAG_OVERLAPPED, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(h), "multipassport-worker")
	defer f.Close()
	var peer uint32
	if windows.GetNamedPipeServerProcessId(h, &peer) != nil || peer != uint32(pid) {
		return os.ErrPermission
	}
	parent, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, peer)
	if e != nil {
		return e
	}
	defer windows.CloseHandle(parent)
	path := make([]uint16, 32768)
	n := uint32(len(path))
	exe, e := os.Executable()
	if e != nil || windows.QueryFullProcessImageName(parent, 0, &path[0], &n) != nil || windows.UTF16ToString(path[:n]) != exe {
		return os.ErrPermission
	}
	return runAdapter(f, args[2] == "full", ipv6)
}
