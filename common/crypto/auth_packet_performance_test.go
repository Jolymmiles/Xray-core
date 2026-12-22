package crypto_test

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/protocol"
)

// plainAuthenticator seals and opens a chunk as it is. The benchmarks below
// use it to measure how the reader and the writer frame and buffer a chunk,
// which a cipher's cost would hide.
type plainAuthenticator struct{}

func (plainAuthenticator) NonceSize() int { return 0 }
func (plainAuthenticator) Overhead() int  { return 0 }

func (plainAuthenticator) Open(_, cipherText []byte) ([]byte, error) {
	return cipherText, nil
}

func (plainAuthenticator) Seal(dst, plainText []byte) ([]byte, error) {
	return append(dst, plainText...), nil
}

// fixedPadding announces VMess's longest padding and adds none, so the writer
// checks a chunk against the padding without paying for random bytes.
type fixedPadding struct{}

func (fixedPadding) MaxPaddingLen() uint16  { return 64 }
func (fixedPadding) NextPaddingLen() uint16 { return 0 }

// chunkWire returns one chunk of a stream per Read, cut to the buffer it
// reads into, and starts over at the last chunk, so a reader takes one chunk
// per ReadMultiBuffer as from a socket.
type chunkWire struct {
	chunk []byte
	next  int
}

func (w *chunkWire) Read(p []byte) (int, error) {
	n := copy(p, w.chunk[w.next:])
	w.next = (w.next + n) % len(w.chunk)
	return n, nil
}

// BenchmarkAuthenticationReaderPacket measures VMess's packet-mode body
// reader taking one datagram in one chunk: 64 and 1200 bytes are a DNS and a
// QUIC datagram, 8192 bytes fill a Buffer, and 9000 bytes, above buf.Size,
// come only from a peer whose writer sends them. One op is one datagram
// returned and released. At main the 9000-byte chunk takes the stream path,
// which merges it into buffers of buf.Size.
func BenchmarkAuthenticationReaderPacket(b *testing.B) {
	for _, size := range []int{64, 1200, buf.Size, 9000} {
		chunk := binary.BigEndian.AppendUint16(nil, uint16(size))
		chunk = append(chunk, bytes.Repeat([]byte{1}, size)...)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			reader := crypto.NewAuthenticationReader(plainAuthenticator{}, crypto.PlainChunkSizeParser{}, &chunkWire{chunk: chunk}, protocol.TransferTypePacket, nil)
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

// BenchmarkAuthenticationWriterPacket measures VMess's packet-mode body writer
// sealing one datagram into one chunk, with a padding generator in place. The
// writer refuses a chunk that does not fit a Buffer with the longest padding,
// so its largest datagram, "max", is below buf.Size. One op is one datagram
// written.
func BenchmarkAuthenticationWriterPacket(b *testing.B) {
	largest := buf.Size - 2 - int(fixedPadding{}.MaxPaddingLen())
	for _, c := range []struct {
		name string
		size int
	}{{"64", 64}, {"1200", 1200}, {"max", largest}} {
		payload := bytes.Repeat([]byte{1}, c.size)
		b.Run(c.name, func(b *testing.B) {
			var wire countingWriter
			writer := crypto.NewAuthenticationWriter(plainAuthenticator{}, crypto.PlainChunkSizeParser{}, &wire, protocol.TransferTypePacket, fixedPadding{})
			b.SetBytes(int64(c.size))
			b.ReportAllocs()
			for b.Loop() {
				datagram := buf.New()
				datagram.Write(payload)
				if err := writer.WriteMultiBuffer(buf.MultiBuffer{datagram}); err != nil {
					b.Fatal(err)
				}
			}
			if wire.n != int64(b.N)*int64(c.size+2) {
				b.Fatalf("wrote %d bytes in %d ops, want a chunk of %d bytes each", wire.n, b.N, c.size+2)
			}
		})
	}
}

// countingWriter counts the bytes written to it.
type countingWriter struct{ n int64 }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return len(p), nil
}
