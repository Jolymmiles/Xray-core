package encoding_test

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/proxy/vless/encoding"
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

// BenchmarkLengthPacketReader measures a steady-state read of one datagram by
// the reader of VLESS's length-prefixed UDP framing: 64 and 1200 bytes are a
// DNS and a QUIC datagram, 8192 bytes fill a Buffer, and 9000 bytes, above
// buf.Size, come only from a peer whose writer sends them. One op is one
// datagram returned and released. Reading the 9000 bytes the same way works
// at main, where the reader returns them in two buffers.
func BenchmarkLengthPacketReader(b *testing.B) {
	for _, size := range []int{64, 1200, buf.Size, 9000} {
		frame := binary.BigEndian.AppendUint16(nil, uint16(size))
		frame = append(frame, bytes.Repeat([]byte{1}, size)...)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			reader := encoding.NewLengthPacketReader(&loopingWire{wire: frame})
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
