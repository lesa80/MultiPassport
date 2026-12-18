//go:build !darwin

package device

import (
	"context"
	"net"
)

var networkLookup = net.DefaultResolver.LookupNetIP

func prepareRemote(context.Context, *Client) error { return nil }
