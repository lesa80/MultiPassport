module multipassport.local/v2/android/mobile

go 1.27.0

require (
	github.com/xjasonlyu/tun2socks/v2 v2.7.0
	golang.org/x/sys v0.51.0
	multipassport.local/v2 v2.0.0
	multipassport.local/v2/macclient/capture v0.0.0
)

require (
	github.com/google/btree v1.1.3 // indirect
	golang.org/x/exp v0.0.0-20260611194520-c48552f49976 // indirect
	golang.org/x/mobile v0.0.0-20261210021432-8278c22f72ca // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
	gvisor.dev/gvisor v0.0.0-20260701204157-69c2d17aea96 // indirect
)

replace multipassport.local/v2 => ../..

replace multipassport.local/v2/macclient/capture => ../../macclient/capture
