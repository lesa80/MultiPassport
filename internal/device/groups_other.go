//go:build !darwin

package device

import (
	"context"
	"errors"
	"net"
)

func dialLocal(_ context.Context, d Decision, _ bool, _ string) (net.Conn, Decision, error) {
	return nil, d, errors.New("локальный выход недоступен на этой платформе")
}
