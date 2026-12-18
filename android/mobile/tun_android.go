package mobile

import "golang.org/x/sys/unix"

// TunnelName reads the actual interface from a borrowed VpnService descriptor.
// The caller owns fd. Some devices may require the LinkProperties fallback.
func TunnelName(fd int) string {
	req, err := unix.NewIfreq("")
	if err != nil || unix.IoctlIfreq(fd, unix.TUNGETIFF, req) != nil {
		return ""
	}
	return req.Name()
}
