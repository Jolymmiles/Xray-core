package internet

import (
	"github.com/xtls/xray-core/common/net"
)

// SystemUDPConn returns the UDP socket of conn if conn is what ListenSystemUDP
// returns: the socket itself, or on Windows windowsUDPConn, which skips a
// datagram the socket fails as too long. A reader that takes the socket reads
// past that wrapper, so it handles net.IsMessageTooLong itself, as the UDP
// hub, dropCutDatagrams and TempUDPConn do. Any other type is not the socket,
// even one that embeds it: a mask may read otherwise.
func SystemUDPConn(conn net.PacketConn) (*net.UDPConn, bool) {
	switch c := conn.(type) {
	case *net.UDPConn:
		return c, true
	case *windowsUDPConn:
		return c.UDPConn, true
	}
	return nil, false
}
