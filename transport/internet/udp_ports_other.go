//go:build !linux

package internet

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// CanListenPorts reports whether WithListenPorts works on this system.
const CanListenPorts = false

func listenUDPPorts(context.Context, *net.UDPAddr, []net.Port, int, *SocketConfig) (net.PacketConn, error) {
	return nil, errors.New("one connection for several ports needs Linux")
}
