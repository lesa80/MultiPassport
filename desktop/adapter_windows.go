package main

import (
	"crypto/sha256"
	"fmt"
	"golang.org/x/sys/windows"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

var driver []byte

func openDriver() (windows.Handle, func(), error) {
	if fmt.Sprintf("%x", sha256.Sum256(driver)) != "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce" {
		return 0, nil, os.ErrInvalid
	}
	root, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if e != nil {
		return 0, nil, e
	}
	dir, e := os.MkdirTemp(root, "MultiPassport-Wintun-")
	if e != nil {
		return 0, nil, e
	}
	path := filepath.Join(dir, "wintun.dll")
	clean := func() { os.Remove(path); os.Remove(dir) }
	if e = os.WriteFile(path, driver, 0600); e != nil {
		clean()
		return 0, nil, e
	}
	dll, e := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if e != nil {
		clean()
		return 0, nil, e
	}
	return dll, func() { windows.FreeLibrary(dll); clean() }, nil
}

// The worker creates its own adapter and never modifies a physical NIC.
// All IP Helper entries are on that ephemeral LUID and die with it.
func configureAdapter(luid ip.LUID, full, v6 bool) error {
	for _, family := range []ip.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		is6 := family == windows.AF_INET6
		if is6 && !v6 && !full {
			continue
		}
		cfg, e := luid.IPInterface(family)
		if e != nil {
			return e
		}
		cfg.UseAutomaticMetric = false
		cfg.Metric = 1
		cfg.NLMTU = 1500
		cfg.DadTransmits = 0
		cfg.RouterDiscoveryBehavior = ip.RouterDiscoveryDisabled
		cfg.ManagedAddressConfigurationSupported = false
		cfg.OtherStatefulConfigurationSupported = false
		if e = cfg.Set(); e != nil {
			return e
		}
		addr := "198.18.0.1/16"
		if is6 {
			addr = "fd4d:5054:3200::1/112"
		}
		if e = luid.AddIPAddress(netip.MustParsePrefix(addr)); e != nil {
			return e
		}
		if !is6 {
			if e = luid.SetDNS(family, []netip.Addr{netip.MustParseAddr("198.18.0.2")}, nil); e != nil {
				return e
			}
		}
		if full {
			prefixes := []string{"0.0.0.0/1", "128.0.0.0/1"}
			via := netip.IPv4Unspecified()
			if is6 {
				prefixes = []string{"2000::/3"}
				via = netip.IPv6Unspecified()
			}
			for _, p := range prefixes {
				if e = luid.AddRoute(netip.MustParsePrefix(p), via, 1); e != nil {
					return e
				}
			}
		}
	}
	return nil
}

func runAdapter(f *os.File, full, v6 bool) error {
	dll, clean, e := openDriver()
	if e != nil {
		return e
	}
	defer clean()
	fn := map[string]uintptr{}
	for _, name := range []string{"CreateAdapter", "CloseAdapter", "GetAdapterLUID", "StartSession", "EndSession", "GetReadWaitEvent", "ReceivePacket", "ReleaseReceivePacket", "AllocateSendPacket", "SendPacket"} {
		fn[name], e = windows.GetProcAddress(dll, "Wintun"+name)
		if e != nil {
			return e
		}
	}
	label := windows.StringToUTF16Ptr("MultiPassport")
	adapter, _, err := syscall.SyscallN(fn["CreateAdapter"], uintptr(unsafe.Pointer(label)), uintptr(unsafe.Pointer(label)), 0)
	if adapter == 0 {
		return err
	}
	defer syscall.SyscallN(fn["CloseAdapter"], adapter)
	var luid ip.LUID
	syscall.SyscallN(fn["GetAdapterLUID"], adapter, uintptr(unsafe.Pointer(&luid)))
	if luid == 0 {
		return os.ErrInvalid
	}
	session, _, err := syscall.SyscallN(fn["StartSession"], adapter, 4<<20)
	if session == 0 {
		return err
	}
	defer syscall.SyscallN(fn["EndSession"], session)
	event, _, _ := syscall.SyscallN(fn["GetReadWaitEvent"], session)
	if event == 0 {
		return os.ErrInvalid
	}
	if e = configureAdapter(luid, full, v6); e != nil {
		return e
	}
	if _, e = f.Write([]byte{1}); e != nil {
		return e
	}
	stream := &packetPipe{ReadWriteCloser: f}
	var wg sync.WaitGroup
	wg.Add(1)
	quit := make(chan struct{})
	go func() {
		defer wg.Done()
		defer close(quit)
		defer f.Close()
		buf := make([]byte, 1500)
		for {
			n, e := stream.Read(buf)
			if e != nil {
				return
			}
			ptr, _, errno := syscall.SyscallN(fn["AllocateSendPacket"], session, uintptr(n))
			if ptr == 0 {
				if errno == windows.ERROR_BUFFER_OVERFLOW {
					continue
				}
				return
			}
			copy(packetBytes(ptr, n), buf[:n])
			syscall.SyscallN(fn["SendPacket"], session, ptr)
		}
	}()
	defer func() { f.Close(); wg.Wait() }()
	for {
		select {
		case <-quit:
			return nil
		default:
		}
		var size uint32
		ptr, _, errno := syscall.SyscallN(fn["ReceivePacket"], session, uintptr(unsafe.Pointer(&size)))
		if ptr == 0 {
			if errno != windows.ERROR_NO_MORE_ITEMS {
				return errno
			}
			if _, e = windows.WaitForSingleObject(windows.Handle(event), 200); e != nil {
				return e
			}
			continue
		}
		if size > 0 && size <= 1500 {
			_, e = stream.Write(packetBytes(ptr, int(size)))
		}
		syscall.SyscallN(fn["ReleaseReceivePacket"], session, ptr)
		if e != nil {
			return e
		}
	}
}

// The buffer belongs to the native ring until SendPacket/ReleaseReceivePacket.
func packetBytes(ptr uintptr, n int) []byte {
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&ptr)), n)
}
