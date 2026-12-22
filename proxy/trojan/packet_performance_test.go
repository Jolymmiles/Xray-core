package trojan_test

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	. "github.com/xtls/xray-core/proxy/trojan"
)

// loopingWire returns the bytes of a framed stream in turn and starts over at
// its end, so a reader reads the same datagram forever.
type loopingWire struct {
	wire []byte
	next int
}

func (w *loopingWire) Read(p []byte) (int, error) {
	n := copy(p, w.wire[w.next:])
	w.next = (w.next + n) % len(w.wire)
	return n, nil
}

// countingWriter counts the bytes written to it.
type countingWriter struct{ n int64 }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return len(p), nil
}

// benchmarkDatagramHeader is the header of a Trojan datagram to
// 192.0.2.7:5353 of size bytes: its address, its length and CRLF.
func benchmarkDatagramHeader(size int) []byte {
	header := []byte{0x01, 192, 0, 2, 7}
	header = binary.BigEndian.AppendUint16(header, 5353)
	header = binary.BigEndian.AppendUint16(header, uint16(size))
	return append(header, '\r', '\n')
}

// BenchmarkPacketReader measures a steady-state read of one datagram by
// Trojan's UDP reader: 64 and 1200 bytes are a DNS and a QUIC datagram, 8192
// bytes fill a Buffer, and 9000 bytes, above the 8192 the writer sends, come
// only from another peer. One op is one datagram returned and released. At
// main the reader refuses the 9000-byte datagram as oversize, so that case
// measures the candidate only.
func BenchmarkPacketReader(b *testing.B) {
	for _, size := range []int{64, 1200, buf.Size, 9000} {
		frame := append(benchmarkDatagramHeader(size), bytes.Repeat([]byte{1}, size)...)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			reader := &PacketReader{Reader: &loopingWire{wire: frame}}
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

// BenchmarkPacketWriter measures Trojan's UDP writer framing one datagram and
// writing it in one Write. One op is one datagram written. The 8192-byte
// datagram, which with its header does not fit a Buffer, takes a buffer of
// its own; at main the writer fails on it, so that case measures the
// candidate only.
func BenchmarkPacketWriter(b *testing.B) {
	destination := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 7}), 5353)
	for _, size := range []int{64, 1200, buf.Size} {
		payload := bytes.Repeat([]byte{1}, size)
		framed := int64(len(benchmarkDatagramHeader(size)) + size)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var wire countingWriter
			writer := &PacketWriter{Writer: &wire, Target: destination}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				datagram := buf.New()
				datagram.Write(payload)
				if err := writer.WriteMultiBuffer(buf.MultiBuffer{datagram}); err != nil {
					b.Fatal(err)
				}
			}
			if wire.n != int64(b.N)*framed {
				b.Fatalf("wrote %d bytes in %d ops, want a datagram of %d bytes each", wire.n, b.N, framed)
			}
		})
	}
}
