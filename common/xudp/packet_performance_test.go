package xudp_test

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/xudp"
)

// loopingWire returns the bytes of a framed stream in turn and starts over at
// its end, so a reader reads the same frame forever.
type loopingWire struct {
	wire []byte
	next int
}

func (w *loopingWire) Read(p []byte) (int, error) {
	n := copy(p, w.wire[w.next:])
	w.next = (w.next + n) % len(w.wire)
	return n, nil
}

var benchmarkSource = net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 7}), 5353)

// benchmarkKeepFrame frames payload as the server sends a reply: a Keep frame
// with data, addressed to its UDP source.
func benchmarkKeepFrame(payload []byte) []byte {
	meta := buf.New()
	defer meta.Release()
	meta.Write([]byte{0, 0, 2, 1, 2}) // session ID 0, Keep, data, UDP
	common.Must(xudp.AddrParser.WriteAddressPort(meta, benchmarkSource.Address, benchmarkSource.Port))
	frame := binary.BigEndian.AppendUint16(nil, uint16(meta.Len()))
	frame = append(frame, meta.Bytes()...)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
	return append(frame, payload...)
}

// BenchmarkPacketReader measures a steady-state read of one datagram by the
// XUDP client's reader: 64 and 1200 bytes are a DNS and a QUIC datagram, 8192
// bytes fill a Buffer, and 9000 bytes, above buf.Size, come only from a peer
// whose writer sends them. One op is one datagram returned and released. At
// main the reader fails on the 9000-byte datagram, so that case measures the
// candidate only.
func BenchmarkPacketReader(b *testing.B) {
	for _, size := range []int{64, 1200, buf.Size, 9000} {
		frame := benchmarkKeepFrame(bytes.Repeat([]byte{1}, size))
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			reader := xudp.NewPacketReader(&loopingWire{wire: frame})
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				mb, err := reader.ReadMultiBuffer()
				if err != nil || mb.Len() != int32(size) {
					b.Fatalf("read %d bytes, want %d: %v", mb.Len(), size, err)
				}
				buf.ReleaseMulti(mb)
			}
		})
	}
}

// BenchmarkPacketWriter measures the XUDP client's writer framing one datagram
// of an open session. It skips a datagram that does not fit a Buffer with
// room for the longest frame header, so its largest datagram, "max", is
// below buf.Size. One op is one datagram framed and released.
func BenchmarkPacketWriter(b *testing.B) {
	for _, c := range []struct {
		name string
		size int
	}{{"64", 64}, {"1200", 1200}, {"max", buf.Size - 666}} {
		payload := bytes.Repeat([]byte{1}, c.size)
		b.Run(c.name, func(b *testing.B) {
			var framed buf.MultiBufferContainer
			// A Dest that is not UDP is a session whose New frame went out.
			writer := xudp.NewPacketWriter(&framed, net.Destination{}, [8]byte{})
			b.SetBytes(int64(c.size))
			b.ReportAllocs()
			for b.Loop() {
				datagram := buf.New()
				datagram.Write(payload)
				source := benchmarkSource
				datagram.UDP = &source
				if err := writer.WriteMultiBuffer(buf.MultiBuffer{datagram}); err != nil {
					b.Fatal(err)
				}
				if len(framed.MultiBuffer) != 1 {
					b.Fatalf("framed %d buffers, want 1", len(framed.MultiBuffer))
				}
				framed.MultiBuffer = buf.ReleaseMulti(framed.MultiBuffer)
			}
		})
	}
}
