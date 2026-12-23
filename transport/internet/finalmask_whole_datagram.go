package internet

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// wholeDatagramConn reads a UDP socket for a path that hands each datagram on
// as it is, below its masks. A mask hides the socket from the reader above,
// and what it takes off a packet hides the cut of one longer than the read:
// only the read of the socket itself shows it. ReadFrom drops such a datagram
// and reads the next, so that no mask decodes the start of a packet as a
// whole one.
type wholeDatagramConn struct {
	net.PacketConn
	socket interface {
		ReadMsgUDP([]byte, []byte) (int, int, int, *net.UDPAddr, error)
	}
	drops net.DropLog
}

// DropCutDatagrams returns conn reading as wholeDatagramConn does if it is a
// UDP socket (SystemUDPConn), and conn itself otherwise. A listener that reads
// its socket with ReadFrom calls it on the conn of ListenRawPacket, which
// returns a socket without masks as it is.
func DropCutDatagrams(conn net.PacketConn) net.PacketConn {
	socket, ok := SystemUDPConn(conn)
	if !ok {
		return conn
	}
	return &wholeDatagramConn{PacketConn: conn, socket: socket}
}

// ReadFrom reads a datagram that fits p. The flags of the read mark one that
// it cut short, and Windows fails such a read as too long.
func (c *wholeDatagramConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, _, flags, addr, err := c.socket.ReadMsgUDP(p, nil)
		if net.IsTruncated(flags) || net.IsMessageTooLong(err) {
			if c.drops.Due() {
				errors.LogDebug(context.Background(), "dropped a UDP datagram longer than the ", len(p), " bytes a read takes")
			}
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		return n, addr, nil
	}
}
