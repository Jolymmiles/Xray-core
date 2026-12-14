package multiplex

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Ported from the fork's common/mux/packet_size_test.go (docs/FORK.md, UDP
// datagrams above buf.Size).

func forkLinkPair() (*transport.Link, *transport.Link) {
	opt := pipe.WithoutSizeLimit()
	uplinkReader, uplinkWriter := pipe.New(opt)
	downlinkReader, downlinkWriter := pipe.New(opt)
	return &transport.Link{Reader: uplinkReader, Writer: downlinkWriter},
		&transport.Link{Reader: downlinkReader, Writer: uplinkWriter}
}

// A peer may frame a packet above buf.Size, up to the 65535 bytes the length
// allows. The reader must read the packet whole and leave the stream at the
// next frame, instead of failing, which ends the mux connection with every
// session on it.
func TestForkPacketReaderKeepsLargePacketsWhole(t *testing.T) {
	payload := bytes.Repeat([]byte{7}, 9000)
	var stream bytes.Buffer
	stream.Write(binary.BigEndian.AppendUint16(nil, uint16(len(payload))))
	stream.Write(payload)
	stream.WriteString("next frame")

	destination := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 53)
	mb, err := readPacket(&stream, destination)
	if err != nil || len(mb) != 1 || !bytes.Equal(mb[0].Bytes(), payload) {
		t.Fatalf("readPacket() = %d buffers of %d bytes, %v; want the packet of %d bytes", len(mb), mb.Len(), err, len(payload))
	}
	if mb[0].UDP == nil || *mb[0].UDP != destination {
		t.Fatalf("the packet is addressed to %v, want %v", mb[0].UDP, destination)
	}
	buf.ReleaseMulti(mb)
	if stream.String() != "next frame" {
		t.Fatalf("the reader left %d bytes, want the next frame", stream.Len())
	}
}

// The server worker must hand a large packet on whole, and keep serving the
// sessions that were open before it.
func TestForkServerWorkerKeepsLargePacketsWhole(t *testing.T) {
	type delivery struct {
		destination string
		sizes       []int
	}
	received := make(chan delivery, 4)
	dispatch := func(ctx context.Context, dest net.Destination, link *transport.Link) error {
		go func() {
			for {
				mb, err := link.Reader.ReadMultiBuffer()
				if !mb.IsEmpty() {
					sizes := make([]int, len(mb))
					for i, b := range mb {
						sizes[i] = int(b.Len())
					}
					received <- delivery{dest.NetAddr(), sizes}
				}
				buf.ReleaseMulti(mb)
				if err != nil {
					return
				}
			}
		}()
		return nil
	}
	serverUplink, serverDownlink := forkLinkPair()
	worker := NewServerWorker(context.Background(), dispatch, serverUplink)
	t.Cleanup(func() { common.Close(serverDownlink.Writer); worker.Close() })

	packetFrame := func(id uint16, status SessionStatus, target net.Destination, payload *buf.Buffer) buf.MultiBuffer {
		frame := buf.New()
		common.Must((FrameMetadata{SessionID: id, SessionStatus: status, Target: target, Option: OptionData}).WriteTo(frame))
		common.Must2(frame.Write(binary.BigEndian.AppendUint16(nil, uint16(payload.Len()))))
		return buf.MultiBuffer{frame, payload}
	}

	second := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 2}), 53)
	common.Must(serverDownlink.Writer.WriteMultiBuffer(packetFrame(2, SessionStatusNew, second, buf.FromBytes([]byte("ping")))))
	select {
	case got := <-received:
		if got.destination != second.NetAddr() || len(got.sizes) != 1 || got.sizes[0] != 4 {
			t.Fatalf("%s received buffers of %v bytes, want %s one of 4", got.destination, got.sizes, second.NetAddr())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the open session was not served")
	}

	first := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 53)
	large := buf.NewWithSize(9000)
	large.Extend(9000)
	common.Must(serverDownlink.Writer.WriteMultiBuffer(packetFrame(1, SessionStatusNew, first, large)))
	common.Must(serverDownlink.Writer.WriteMultiBuffer(packetFrame(2, SessionStatusKeep, second, buf.FromBytes([]byte("pong")))))

	want := map[string]int{first.NetAddr(): 9000, second.NetAddr(): 4}
	for len(want) > 0 {
		select {
		case got := <-received:
			size, ok := want[got.destination]
			if !ok || len(got.sizes) != 1 || got.sizes[0] != size {
				t.Fatalf("%s received buffers of %v bytes, want what is left of %v", got.destination, got.sizes, want)
			}
			delete(want, got.destination)
		case <-worker.WaitClosed():
			t.Fatal("the worker ended the mux connection on the large packet")
		case <-time.After(10 * time.Second):
			t.Fatalf("%v were not served", want)
		}
	}
}

// encodeAll encodes everything a session offers, as the carrier does.
func encodeAll(t *testing.T, s *Session, mb buf.MultiBuffer) buf.MultiBuffer {
	t.Helper()
	var frames buf.MultiBuffer
	for first := true; first || len(mb) != 0; first = false {
		out, err := s.encodeBatch(&mb)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, out...)
	}
	return frames
}

type framedPacket struct {
	meta FrameMetadata
	data []byte
}

func (p framedPacket) String() string {
	return fmt.Sprintf("{status %d, target %v, %d bytes}", p.meta.SessionStatus, p.meta.Target, len(p.data))
}

func decodePackets(t *testing.T, frames buf.MultiBuffer) []framedPacket {
	t.Helper()
	var wire bytes.Buffer
	for _, b := range frames {
		wire.Write(b.Bytes())
	}
	buf.ReleaseMulti(frames)
	var packets []framedPacket
	for {
		var meta FrameMetadata
		if err := meta.Unmarshal(&wire, false); err != nil {
			if err != io.EOF {
				t.Fatalf("after %d frames: %v", len(packets), err)
			}
			return packets
		}
		var data []byte
		if meta.Option.Has(OptionData) {
			var size uint16
			common.Must(binary.Read(&wire, binary.BigEndian, &size))
			data = make([]byte, size)
			common.Must2(io.ReadFull(&wire, data))
		}
		packets = append(packets, framedPacket{meta, data})
	}
}

// An older Xray mux reader ends the connection on a packet above buf.Size, so
// the writer drops one rather than frame it.
func TestForkWriterDropsPacketsOlderReadersRefuse(t *testing.T) {
	destination := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 53)
	s := &Session{ID: 1, target: destination, first: true}
	large := buf.NewWithSize(buf.Size + 1)
	large.Extend(buf.Size + 1)
	fits := buf.NewWithSize(buf.Size)
	fits.Extend(buf.Size)
	var sizes []int
	for _, p := range decodePackets(t, encodeAll(t, s, buf.MultiBuffer{large, fits, buf.FromBytes([]byte("small"))})) {
		if p.meta.Option.Has(OptionData) {
			sizes = append(sizes, len(p.data))
		}
	}
	if len(sizes) != 2 || sizes[0] != buf.Size || sizes[1] != len("small") {
		t.Fatalf("framed packets of %v bytes, want %d and %d", sizes, buf.Size, len("small"))
	}
}

// arrivingStream hands out its bytes one at a time, as a peer's bytes arrive,
// and records the largest buffer a reader offered for them.
type arrivingStream struct {
	bytes   *bytes.Reader
	largest int
}

func (s *arrivingStream) Read(p []byte) (int, error) {
	s.largest = max(s.largest, cap(p))
	return s.bytes.Read(p[:min(len(p), 1)])
}

// A stalled peer must hold no more memory than it sent: the reader reads a
// packet into buffers of buf.Size as it arrives and still returns it whole.
func TestForkPacketReaderTakesMemoryAsThePacketArrives(t *testing.T) {
	destination := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 53)
	for _, size := range []int{buf.Size, buf.Size + 1, 9000, 65535} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i % 251)
		}
		stream := &arrivingStream{bytes: bytes.NewReader(append(binary.BigEndian.AppendUint16(nil, uint16(size)), payload...))}
		mb, err := readPacket(stream, destination)
		if err != nil {
			t.Fatalf("reading a packet of %d bytes: %v", size, err)
		}
		if len(mb) != 1 || !bytes.Equal(mb[0].Bytes(), payload) || mb[0].UDP == nil || *mb[0].UDP != destination {
			t.Fatalf("read %d buffers of %d bytes, want the packet of %d bytes to %v whole", len(mb), mb.Len(), size, destination)
		}
		buf.ReleaseMulti(mb)
		if stream.largest > buf.Size {
			t.Fatalf("a packet of %d bytes was read into a buffer of %d bytes before it arrived, want at most %d", size, stream.largest, buf.Size)
		}
	}
}

// When the writer drops a session's first packet, the next one opens the
// session and must reach its own destination, not the dialed one.
func TestForkWriterSendsThePacketAfterADroppedFirstOneToItsDestination(t *testing.T) {
	dialed := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 53)
	next := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 2}), 54)
	for _, oneWrite := range []bool{true, false} {
		s := &Session{ID: 1, target: dialed, globalID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, first: true}
		large := buf.NewWithSize(9000)
		large.Extend(9000)
		large.UDP = &dialed
		small := buf.New()
		small.Extend(100)
		small.UDP = &next
		var frames buf.MultiBuffer
		if oneWrite {
			frames = encodeAll(t, s, buf.MultiBuffer{large, small})
		} else {
			frames = append(encodeAll(t, s, buf.MultiBuffer{large}), encodeAll(t, s, buf.MultiBuffer{small})...)
		}
		packets := decodePackets(t, frames)
		var opening *framedPacket
		for i := range packets {
			if packets[i].meta.Option.Has(OptionData) {
				opening = &packets[i]
				break
			}
		}
		if opening == nil || opening.meta.SessionStatus != SessionStatusNew || len(opening.data) != 100 {
			t.Fatalf("one write %v: frames %v, want the 100-byte packet to open the session", oneWrite, packets)
		}
		if opening.meta.Target.NetAddr() != next.NetAddr() {
			t.Fatalf("one write %v: the opening frame names %v, want %v", oneWrite, opening.meta.Target, next)
		}
	}
}

// Sniffing's destOverride and FakeDNS put a domain in the session target. The
// opening frame keeps it unless a dropped packet came before it and the
// packet it carries goes elsewhere.
func TestForkWriterKeepsTheSessionTargetForThePacketsOfItsAddress(t *testing.T) {
	target := net.UDPDestination(net.DomainAddress("example.com"), 443)
	sniffed := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 443)
	for _, dropFirst := range []bool{false, true} {
		s := &Session{ID: 1, target: target, globalID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, first: true}
		var mb buf.MultiBuffer
		if dropFirst {
			large := buf.NewWithSize(9000)
			large.Extend(9000)
			large.UDP = &sniffed
			mb = append(mb, large)
		}
		small := buf.New()
		small.Extend(100)
		small.UDP = &sniffed
		packets := decodePackets(t, encodeAll(t, s, append(mb, small)))
		if len(packets) == 0 || packets[0].meta.SessionStatus != SessionStatusNew || packets[0].meta.Target != target {
			t.Fatalf("drop first %v: frames %v, want a new session to %v first", dropFirst, packets, target)
		}
	}
}
