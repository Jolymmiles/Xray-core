package xudp_test

import (
	"encoding/binary"
	"io"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// readFramePacket reads the packet of a frame as the multiplex server does:
// its length, then its bytes, addressed to the frame's target.
func readFramePacket(t *testing.T, frames io.Reader) []byte {
	t.Helper()
	var size uint16
	common.Must(binary.Read(frames, binary.BigEndian, &size))
	packet := make([]byte, size)
	common.Must2(io.ReadFull(frames, packet))
	return packet
}

// The first frame opens the XUDP session on the server, which sends its packet
// to the frame's target. When the writer skips the session's first datagram,
// empty or too large to frame, the next one opens the session instead and
// must still reach its own destination, not the one the session was dialed
// for.
func TestPacketWriterSendsTheDatagramAfterASkippedFirstOneToItsDestination(t *testing.T) {
	dialed := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 53)
	next := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 2}), 54)
	globalID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, skipped := range []int32{0, 8000, 9000} {
		var frames buf.MultiBufferContainer
		writer := xudp.NewPacketWriter(&frames, dialed, globalID)
		first := buf.NewWithSize(max(skipped, 1))
		first.Extend(skipped)
		first.UDP = &dialed
		second := buf.New()
		second.Extend(100)
		second.UDP = &next
		common.Must(writer.WriteMultiBuffer(buf.MultiBuffer{first, second}))

		// The server reads the frame as multiplex.ServerWorker does.
		var meta multiplex.FrameMetadata
		common.Must(meta.Unmarshal(&frames, false))
		if meta.SessionStatus != multiplex.SessionStatusNew || meta.Target.Network != net.Network_UDP || meta.GlobalID != globalID {
			t.Fatalf("skipped %d bytes: the first frame has status %d, network %v and global ID %v, want a new UDP session with %v",
				skipped, meta.SessionStatus, meta.Target.Network, meta.GlobalID, globalID)
		}
		packet := readFramePacket(t, &frames)
		if len(packet) != 100 || meta.Target.NetAddr() != next.NetAddr() {
			t.Fatalf("skipped %d bytes: the server got %d bytes for %v, want 100 for %v", skipped, len(packet), meta.Target, next)
		}
		if frames.Len() != 0 {
			t.Fatalf("skipped %d bytes: %d bytes follow the datagram, want none", skipped, frames.Len())
		}
	}
}

// A session's target may not be the address its datagrams carry: sniffing's
// destOverride and FakeDNS put a domain there. The frame that opens the
// session must keep the target unless a skipped datagram came before it and
// the datagram it carries goes elsewhere.
func TestPacketWriterKeepsTheSessionTargetForTheDatagramsOfItsAddress(t *testing.T) {
	target := net.UDPDestination(net.DomainAddress("example.com"), 443)
	sniffed := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 443)
	for _, skipFirst := range []bool{false, true} {
		var frames buf.MultiBufferContainer
		writer := xudp.NewPacketWriter(&frames, target, [8]byte{1, 2, 3, 4, 5, 6, 7, 8})
		var mb buf.MultiBuffer
		if skipFirst {
			large := buf.NewWithSize(9000)
			large.Extend(9000)
			large.UDP = &sniffed
			mb = append(mb, large)
		}
		small := buf.New()
		small.Extend(100)
		small.UDP = &sniffed
		common.Must(writer.WriteMultiBuffer(append(mb, small)))

		var meta multiplex.FrameMetadata
		common.Must(meta.Unmarshal(&frames, false))
		if meta.SessionStatus != multiplex.SessionStatusNew || meta.Target != target {
			t.Fatalf("skip first %v: the first frame has status %d and target %v, want a new session to %v", skipFirst, meta.SessionStatus, meta.Target, target)
		}
	}
}

// The VLESS outbound writes a batch of one nil buffer to have Vision pad a
// request header whose first payload did not come in time. That is no
// datagram: the writer sends nothing for it, and the session's first datagram
// opens the session with the target it was dialed for.
func TestPacketWriterTakesANilBufferForNoDatagram(t *testing.T) {
	target := net.UDPDestination(net.DomainAddress("example.com"), 443)
	sniffed := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 443)
	var frames buf.MultiBufferContainer
	writer := xudp.NewPacketWriter(&frames, target, [8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	common.Must(writer.WriteMultiBuffer(make(buf.MultiBuffer, 1)))
	if frames.Len() != 0 {
		t.Fatalf("the writer sent %d bytes for a nil buffer, want none", frames.Len())
	}

	first := buf.New()
	first.Extend(100)
	first.UDP = &sniffed
	common.Must(writer.WriteMultiBuffer(buf.MultiBuffer{nil, first}))
	var meta multiplex.FrameMetadata
	common.Must(meta.Unmarshal(&frames, false))
	if meta.SessionStatus != multiplex.SessionStatusNew || meta.Target != target {
		t.Fatalf("the first frame has status %d and target %v, want a new session to %v", meta.SessionStatus, meta.Target, target)
	}
	packet := readFramePacket(t, &frames)
	if len(packet) != 100 || frames.Len() != 0 {
		t.Fatalf("the server got a datagram of %d bytes and %d bytes after it, want 100 and none", len(packet), frames.Len())
	}
}
