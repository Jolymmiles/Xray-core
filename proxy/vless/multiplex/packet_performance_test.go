package multiplex

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// benchmarkWire returns the bytes of a framed stream in turn and starts over
// at its end, so a reader reads the same packet forever.
type benchmarkWire struct {
	wire []byte
	next int
}

func (w *benchmarkWire) Read(p []byte) (int, error) {
	n := copy(p, w.wire[w.next:])
	w.next = (w.next + n) % len(w.wire)
	return n, nil
}

var benchmarkPacketTarget = net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 7}), 5353)

// BenchmarkReadPacket measures the read of one packet's data block, which the
// Mux.Cool and XUDP server and client take after a frame's metadata: 64 and
// 1200 bytes are a DNS and a QUIC datagram, 8192 bytes fill a Buffer, and 9000
// bytes, above buf.Size, come only from a peer whose writer sends them. The
// stream comes through a BufferedReader, as from the carrier. One op is one
// packet returned and released.
//
// main has no readPacket: its Mux.Cool reader is common/mux's PacketReader,
// which ends the connection on the 9000-byte packet.
func BenchmarkReadPacket(b *testing.B) {
	for _, size := range []int{64, 1200, buf.Size, 9000} {
		block := binary.BigEndian.AppendUint16(nil, uint16(size))
		block = append(block, bytes.Repeat([]byte{1}, size)...)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			reader := &buf.BufferedReader{Reader: buf.NewReader(&benchmarkWire{wire: block})}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				mb, err := readPacket(reader, benchmarkPacketTarget)
				if err != nil || mb.Len() != int32(size) {
					b.Fatalf("read %d bytes, want %d: %v", mb.Len(), size, err)
				}
				buf.ReleaseMulti(mb)
			}
		})
	}
}

// BenchmarkEncodeBatchPacket measures the writer of an open UDP session
// framing one packet: its metadata frame, and the packet's Buffer moved into
// the batch. It drops a packet above buf.Size, so its largest is 8192 bytes.
// One op is one packet framed and released.
//
// main has no encodeBatch: its Mux.Cool writer is common/mux's Writer.
func BenchmarkEncodeBatchPacket(b *testing.B) {
	for _, size := range []int{64, 1200, buf.Size} {
		payload := bytes.Repeat([]byte{1}, size)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			s := &Session{ID: 1, target: benchmarkPacketTarget}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				packet := buf.New()
				packet.Write(payload)
				target := benchmarkPacketTarget
				packet.UDP = &target
				mb := buf.MultiBuffer{packet}
				frames, err := s.encodeBatch(&mb)
				if err != nil || len(frames) != 2 || frames[1].Len() != int32(size) {
					b.Fatalf("framed %d buffers, %v; want the metadata and the packet", len(frames), err)
				}
				buf.ReleaseMulti(frames)
			}
		})
	}
}
