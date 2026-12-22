package multiplex

import (
	"io"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

// frameReadError distinguishes truncation inside a frame from EOF between frames.
func frameReadError(err error) error {
	if errors.Cause(err) == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readBlock reads one length-prefixed frame component without retaining a partial buffer.
func readBlock(reader io.Reader, limit uint16, oversized string) (*buf.Buffer, error) {
	size, err := serial.ReadUint16(reader)
	if err != nil {
		return nil, err
	}
	if size > limit {
		return nil, errors.New(oversized, size)
	}
	b := buf.New()
	if _, err := b.ReadFullFrom(reader, int32(size)); err != nil {
		b.Release()
		return nil, frameReadError(err)
	}
	return b, nil
}

// readPacket reads one complete packet; its destination belongs to the buffer.
// A peer may frame a packet above buf.Size, up to the 65535 bytes the length
// allows: it stays whole, in a buffer of its own, taken as its bytes arrive
// (docs/FORK.md). Upstream ends the connection on such a packet.
func readPacket(reader io.Reader, dest net.Destination) (buf.MultiBuffer, error) {
	size, err := serial.ReadUint16(reader)
	if err != nil {
		return nil, err
	}
	b, err := buf.ReadDatagram(reader, int32(size))
	if err != nil {
		return nil, frameReadError(err)
	}
	if dest.Network == net.Network_UDP {
		b.UDP = &dest
	}
	return buf.MultiBuffer{b}, nil
}

// copyFramePayload publishes stream data as it arrives and keeps packets whole.
// A closed child discards the remainder without crossing the frame boundary.
func copyFramePayload(reader *buf.BufferedReader, s *Session, dest net.Destination) error {
	if s != nil && s.target.Network == net.Network_UDP {
		mb, err := readPacket(reader, dest)
		if werr := publish(s, mb, reader, 0); werr == errDownlinkTaken {
			return werr
		}
		return err
	}
	size, err := serial.ReadUint16(reader)
	if err != nil {
		return err
	}
	return copyStream(reader, s, int32(size))
}

// publish gives data to s and ends s if it does not take it. Without a
// session it drops data.
func publish(s *Session, data buf.MultiBuffer, reader *buf.BufferedReader, left int32) error {
	if s == nil || data.IsEmpty() {
		buf.ReleaseMulti(data)
		return nil
	}
	err := s.writePayload(data, reader, left)
	if err != nil && err != errDownlinkTaken {
		s.Interrupt()
	}
	return err
}

// copyStream publishes the left bytes that reader still holds of a frame.
func copyStream(reader *buf.BufferedReader, s *Session, left int32) error {
	for left > 0 {
		mb, err := reader.ReadAtMost(left)
		left -= mb.Len()
		// Coalesce cached pieces without reading more from the transport.
		for s != nil && left > 0 && reader.BufferedBytes() > 0 {
			var part buf.MultiBuffer
			part, err = reader.ReadAtMost(left)
			left -= part.Len()
			mb = append(mb, part...)
		}
		if werr := publish(s, mb, reader, left); werr == errDownlinkTaken {
			return werr
		} else if werr != nil {
			s = nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}
