module multipassport.local/v2/macclient/capture

go 1.27.0

require (
	github.com/google/btree v1.1.3 // indirect
	github.com/xjasonlyu/tun2socks/v2 v2.7.0
	golang.org/x/exp v0.0.0-20260611194520-c48552f49976 // indirect
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/time v0.15.0 // indirect
	gvisor.dev/gvisor v0.0.0-20260701204157-69c2d17aea96
)

require multipassport.local/v2 v2.0.0

replace multipassport.local/v2 => ../..
