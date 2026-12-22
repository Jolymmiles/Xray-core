package internet

import (
	"context"

	"github.com/xtls/xray-core/common/net"
)

// NewFinalMaskOverSocket is NewFinalMask with UDP masks over the sockets dial
// and listen give, for tests that script what the socket reads.
func NewFinalMaskOverSocket(udpMasks []UDPMask, dial func(context.Context, net.Destination) (net.PacketConn, net.Addr, error), listen func(context.Context, net.Addr) (net.PacketConn, error)) FinalMask {
	fm := NewFinalMask(nil, udpMasks, nil)
	fm.baseDialUDP, fm.baseListenUDP = dial, listen
	return fm
}
