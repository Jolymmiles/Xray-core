package dokodemo

import (
	"bytes"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// discardPacketConn takes every datagram, so the benchmark below measures the
// writer rather than the kernel.
type discardPacketConn struct{}

func (discardPacketConn) ReadFrom([]byte) (int, stdnet.Addr, error)    { select {} }
func (discardPacketConn) WriteTo(p []byte, _ stdnet.Addr) (int, error) { return len(p), nil }
func (discardPacketConn) Close() error                                 { return nil }
func (discardPacketConn) LocalAddr() stdnet.Addr                       { return &stdnet.UDPAddr{} }
func (discardPacketConn) SetDeadline(time.Time) error                  { return nil }
func (discardPacketConn) SetReadDeadline(time.Time) error              { return nil }
func (discardPacketConn) SetWriteDeadline(time.Time) error             { return nil }

// BenchmarkPacketWriterWriteMultiBuffer measures dokodemo's reply writer
// sending one 1200-byte reply: "target" from the session's target, which
// takes the socket the writer keeps for that source, and "no source" from a
// reply without an IP source, which takes the session's socket. One op is
// one reply written and released.
func BenchmarkPacketWriterWriteMultiBuffer(b *testing.B) {
	target := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 7}), 443)
	back := &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 9}
	payload := bytes.Repeat([]byte{1}, 1200)
	for _, c := range []struct {
		name   string
		source *net.Destination
	}{
		{"target", &target},
		{"no source", nil},
	} {
		b.Run(c.name, func(b *testing.B) {
			writer := NewPacketWriter(discardPacketConn{}, &target, 0, back)
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			for b.Loop() {
				reply := buf.New()
				reply.Write(payload)
				if c.source != nil {
					source := *c.source
					reply.UDP = &source
				}
				if err := writer.WriteMultiBuffer(buf.MultiBuffer{reply}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
