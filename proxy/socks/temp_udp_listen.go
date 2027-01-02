package socks

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/transport/internet"
)

func NewTempUDPConn(ctx context.Context, udpConn net.PacketConn, tcpConn net.Conn, expectedRemote *net.UDPAddr) *TempUDPConn {
	t := &TempUDPConn{
		PacketConn:        udpConn,
		AssociatedTCPConn: tcpConn,
	}
	t.Timer = signal.CancelAfterInactivity(ctx, func() {
		t.Close()
	}, net.ConnIdleTimeout)
	t.ExpectedRemote.Store(expectedRemote)
	return t
}

// TempUDPConn wait for the first packet to determine the remote address
// SetTimeout MUST be called before any read/write operation
type TempUDPConn struct {
	net.PacketConn
	AssociatedTCPConn net.Conn
	ExpectedRemote    atomic.Pointer[net.UDPAddr]
	Timer             *signal.ActivityTimer
	drops             net.DropLog
}

func (c *TempUDPConn) Read(b []byte) (n int, err error) {
	var remote net.Addr
	for {
		var cut bool
		n, remote, cut, err = c.readFrom(b)
		if cut {
			// a read takes up to len(b) bytes: drop a longer datagram rather
			// than pass its start on as a datagram of its own
			if c.drops.Due() {
				errors.LogDebug(context.Background(), "dropped a UDP datagram longer than the ", len(b), " bytes a read takes")
			}
			continue
		}
		if err != nil {
			return
		}
		remote := remote.(*net.UDPAddr)
		expected := c.ExpectedRemote.Load()
		if remote.IP.Equal(expected.IP) {
			if remote.Port == expected.Port {
				c.Timer.Update()
				return
			}
			if expected.Port == 0 {
				c.ExpectedRemote.Store(remote)
				c.Timer.Update()
				return
			}
		}
	}
}

// readFrom reads a datagram into b, and reports whether the read cut it short:
// Linux, macOS and the BSDs mark such a read, and Windows fails it.
func (c *TempUDPConn) readFrom(b []byte) (int, net.Addr, bool, error) {
	socket, ok := internet.SystemUDPConn(c.PacketConn)
	if !ok {
		n, remote, err := c.PacketConn.ReadFrom(b)
		return n, remote, false, err
	}
	n, _, flags, remote, err := socket.ReadMsgUDP(b, nil)
	if net.IsMessageTooLong(err) {
		return 0, nil, true, nil
	}
	return n, remote, net.IsTruncated(flags), err
}

func (c *TempUDPConn) Write(b []byte) (n int, err error) {
	c.Timer.Update()
	return c.PacketConn.WriteTo(b, c.ExpectedRemote.Load())
}

func (c *TempUDPConn) RemoteAddr() net.Addr {
	return c.ExpectedRemote.Load()
}

func (c *TempUDPConn) SetTimeout(d time.Duration) {
	c.Timer.SetTimeout(d)
}

func (c *TempUDPConn) Close() error {
	c.Timer.SetTimeout(0)
	c.AssociatedTCPConn.Close()
	return c.PacketConn.Close()
}
