// SPDX-License-Identifier: MPL-2.0

package singmux

import (
	"io"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
)

// packetReader reads the datagrams of a UDP stream. With per-packet
// addressing each names its destination; without it each goes to the
// stream's destination.
type packetReader struct {
	stream      io.Reader
	unaddressed bool
	destination X.Destination
}

func (r *packetReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	destination, payload, err := r.read()
	if err != nil {
		return nil, err
	}
	buffer := buf.FromBytes(payload)
	buffer.UDP = &destination
	return buf.MultiBuffer{buffer}, nil
}

func (r *packetReader) read() (X.Destination, []byte, error) {
	if !r.unaddressed {
		return readPacket(r.stream)
	}
	payload, err := readPacketPayload(r.stream)
	return r.destination, payload, err
}

// packetWriter writes the datagrams of a UDP stream. With per-packet
// addressing each names its source, the stream's destination when the
// buffer names none. Without it a datagram is its length and payload, with
// no place for a source: a reply goes to the client from whatever source it
// came, as a reply of a Mux.Cool UDP session without XUDP does.
type packetWriter struct {
	stream      io.Writer
	unaddressed bool
	destination X.Destination
	mu          sync.Mutex
	// encoded holds the datagram being written, under mu. It keeps its
	// capacity for the next datagram up to buf.Size, so that a stream that
	// once carried a large datagram does not hold 64 KiB for its life.
	encoded []byte
}

func (w *packetWriter) WriteMultiBuffer(buffers buf.MultiBuffer) error {
	defer buf.ReleaseMulti(buffers)
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, buffer := range buffers {
		encoded, err := w.encode(buffer)
		if err != nil {
			return err
		}
		err = writeFull(w.stream, encoded)
		if cap(encoded) <= buf.Size {
			w.encoded = encoded
		} else {
			w.encoded = nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *packetWriter) encode(buffer *buf.Buffer) ([]byte, error) {
	if w.unaddressed {
		return appendPacketPayload(w.encoded[:0], buffer.Bytes())
	}
	destination := w.destination
	if buffer.UDP != nil {
		destination = *buffer.UDP
	}
	destination.Network = X.Network_UDP
	return appendPacket(w.encoded[:0], destination, buffer.Bytes())
}

var (
	_ buf.Reader = (*packetReader)(nil)
	_ buf.Writer = (*packetWriter)(nil)
)
