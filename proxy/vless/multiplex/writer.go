package multiplex

import (
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

// encodeBatch moves up to four complete wire frames from raw caller custody.
// An offer without buffers contains metadata only.
func (s *Session) encodeBatch(mb *buf.MultiBuffer) (frames buf.MultiBuffer, err error) {
	stream := s.target.Network != net.Network_UDP
	if stream && (*mb).IsEmpty() {
		*mb = buf.ReleaseMulti(*mb)
	}
	metadataOnly := len(*mb) == 0
	for n := 0; n < 4 && (s.first || len(*mb) != 0); n++ {
		var chunk buf.MultiBuffer
		if stream {
			*mb, chunk = buf.SplitSize(*mb, 8*1024)
		} else if len(*mb) != 0 {
			mb2, b := buf.SplitFirst(*mb)
			*mb = mb2
			if b.Len() > buf.Size {
				// An older Xray reader ends the connection on a packet
				// above buf.Size, so the writer drops such a packet, as
				// the XUDP writer drops its own (docs/FORK.md).
				s.noteDropped(b)
				b.Release()
				continue
			}
			chunk = buf.MultiBuffer{b}
		}
		if len(chunk) == 0 && !metadataOnly {
			// Every packet of the offer was dropped: the next one opens
			// the session.
			break
		}
		frame := buf.NewWithSize(1024)
		frames = append(frames, frame)
		meta := FrameMetadata{
			SessionID: s.ID, Target: s.target, GlobalID: s.globalID,
			Inbound: s.inbound, SessionStatus: SessionStatusKeep,
		}
		if s.first {
			s.first = false
			meta.SessionStatus = SessionStatusNew
			// The server sends the opening frame's packet to the frame's
			// target, which stands for the session's first packet. When
			// that packet was dropped and this one goes elsewhere, the
			// frame takes this packet's address; otherwise the target
			// stays, also a domain that sniffing or FakeDNS put there.
			if s.dropped != nil && len(chunk) == 1 && chunk[0].UDP != nil && !sameDestination(*chunk[0].UDP, *s.dropped) {
				meta.Target.Address = chunk[0].UDP.Address
				meta.Target.Port = chunk[0].UDP.Port
			}
		}
		if len(chunk) == 0 {
			return frames, meta.WriteTo(frame)
		}
		if len(chunk) == 1 {
			frame.UDP = chunk[0].UDP
		}
		frames = append(frames, chunk...)
		meta.Option.Set(OptionData)
		if err := meta.WriteTo(frame); err != nil {
			return frames, err
		}
		if _, err := serial.WriteUint16(frame, uint16(chunk.Len())); err != nil {
			return frames, err
		}
	}
	return frames, nil
}

// noteDropped records the address of a packet dropped before the session
// opened. b.UDP can point into pooled metadata, so its address is copied.
func (s *Session) noteDropped(b *buf.Buffer) {
	if !s.first || s.dropped != nil || b.UDP == nil {
		return
	}
	dropped := *b.UDP
	dropped.Address = net.OwnedAddress(dropped.Address)
	s.dropped = &dropped
}

func sameDestination(a, b net.Destination) bool {
	return a.Network == b.Network && a.Port == b.Port && net.AddressEqual(a.Address, b.Address)
}

func endFrame(id uint16, failed bool) buf.MultiBuffer {
	meta := FrameMetadata{SessionID: id, SessionStatus: SessionStatusEnd}
	if failed {
		meta.Option.Set(OptionError)
	}
	frame := buf.NewWithSize(1024)
	common.Must(meta.WriteTo(frame))
	return buf.MultiBuffer{frame}
}
