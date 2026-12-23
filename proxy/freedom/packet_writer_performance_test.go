package freedom

import (
	"bytes"
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// discardUDPConn is a connected UDP socket that takes every datagram, so the
// benchmarks below measure the writers rather than the kernel.
type discardUDPConn struct{ remote *net.UDPAddr }

func (discardUDPConn) Read([]byte) (int, error)               { select {} }
func (discardUDPConn) Write(p []byte) (int, error)            { return len(p), nil }
func (discardUDPConn) Close() error                           { return nil }
func (discardUDPConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (c discardUDPConn) RemoteAddr() net.Addr                 { return c.remote }
func (discardUDPConn) SetDeadline(time.Time) error            { return nil }
func (discardUDPConn) SetReadDeadline(time.Time) error        { return nil }
func (discardUDPConn) SetWriteDeadline(time.Time) error       { return nil }
func (discardUDPConn) ReadFrom([]byte) (int, net.Addr, error) { select {} }
func (discardUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}

// BenchmarkPacketWriterWrite measures freedom's UDP writers sending one
// datagram: "connected" on a connected socket, as a session to one
// destination has, and "unconnected" on a PacketConnWrapper to the
// datagram's own address, as a full-cone session has. 64 and 1200 bytes are
// a DNS and a QUIC datagram, 8192 bytes fill a Buffer, and 9000 bytes are
// above buf.Size, which an inbound hands on whole. One op is one datagram
// written and released. "alternating" sends to two addresses in turn, so that
// no datagram goes where the one before went.
//
// At main NewPacketWriter takes no context and a *FinalRule, and a connected
// socket gets a buf.SequentialWriter.
func BenchmarkPacketWriterWrite(b *testing.B) {
	destination := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 7}), 5353)
	remote := &net.UDPAddr{IP: net.IP{192, 0, 2, 7}, Port: 5353}
	other := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 8}), 5353)
	unconnected := &net.PacketConnWrapper{PacketConn: discardUDPConn{remote: remote}, Dest: remote}
	for _, mode := range []struct {
		name         string
		conn         net.Conn
		destinations [2]net.Destination
	}{
		{"connected", discardUDPConn{remote: remote}, [2]net.Destination{destination, destination}},
		{"unconnected", unconnected, [2]net.Destination{destination, destination}},
		{"alternating", unconnected, [2]net.Destination{destination, other}},
	} {
		for _, size := range []int{64, 1200, buf.Size, 9000} {
			payload := bytes.Repeat([]byte{1}, size)
			b.Run(mode.name+"/"+strconv.Itoa(size), func(b *testing.B) {
				writer := NewPacketWriter(context.Background(), mode.conn, &Handler{}, nil, net.Destination{}, destination, nil)
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for i := 0; b.Loop(); i++ {
					datagram := benchmarkDatagram(payload)
					udp := mode.destinations[i%2]
					datagram.UDP = &udp
					if err := writer.WriteMultiBuffer(buf.MultiBuffer{datagram}); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// benchmarkDatagram holds payload in a Buffer as an inbound hands it on: a
// regular one, or one of its own above buf.Size.
func benchmarkDatagram(payload []byte) *buf.Buffer {
	var b *buf.Buffer
	if len(payload) > buf.Size {
		b = buf.NewWithSize(int32(len(payload)))
	} else {
		b = buf.New()
	}
	b.Write(payload)
	return b
}
