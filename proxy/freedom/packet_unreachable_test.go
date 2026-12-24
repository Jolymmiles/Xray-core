package freedom

import (
	"context"
	"errors"
	stdnet "net"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type unreachablePacketConn struct {
	stdnet.PacketConn
	err  error
	sent []string
}

func (c *unreachablePacketConn) WriteTo(p []byte, _ stdnet.Addr) (int, error) {
	if string(p) == "bad" {
		return 0, c.err
	}
	c.sent = append(c.sent, string(p))
	return len(p), nil
}

// A datagram that the kernel cannot send to its destination says nothing about
// the other destinations of the session, which keep its socket and port.
func TestPacketWriterKeepsTheSessionPastAnUnreachableDestination(t *testing.T) {
	op := func(err error) error { return &stdnet.OpError{Op: "write", Net: "udp", Err: err} }
	for _, tt := range []struct {
		name string
		err  error
		ends bool
	}{
		{"IPv6 on an IPv4 socket", op(&stdnet.AddrError{Err: "non-IPv4 address", Addr: "2001:db8::1"}), false},
		{"closed socket", op(stdnet.ErrClosed), true},
		{"unknown", op(syscall.EIO), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := &unreachablePacketConn{err: tt.err}
			w := &PacketWriter{ctx: context.Background(), PacketConnWrapper: &net.PacketConnWrapper{PacketConn: conn, Dest: &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 9}}, Handler: &Handler{}, drops: udpDrops{ctx: context.Background()}}
			var mb buf.MultiBuffer
			for _, s := range []string{"one", "bad", "two"} {
				b := buf.New()
				b.WriteString(s)
				mb = append(mb, b)
			}
			err := w.WriteMultiBuffer(mb)
			if tt.ends {
				if !errors.Is(err, tt.err) || len(conn.sent) != 1 {
					t.Fatal(err, conn.sent)
				}
				return
			}
			if err != nil || len(conn.sent) != 2 || conn.sent[1] != "two" {
				t.Fatal(err, conn.sent)
			}
		})
	}
}
