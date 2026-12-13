package mux

import (
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
)

type MutexWriter struct {
	sync.Mutex
	buf.Writer
}

func (w *MutexWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.Lock()
	defer w.Unlock()
	return w.Writer.WriteMultiBuffer(mb)
}

// Interrupt and Close reach the wrapped writer, which a worker ends through
// common.Interrupt. They take no lock: a write blocked on a full pipe holds
// it, and only the interrupt unblocks that write.
func (w *MutexWriter) Interrupt() {
	common.Interrupt(w.Writer)
}

func (w *MutexWriter) Close() error {
	return common.Close(w.Writer)
}

type Writer struct {
	dest         net.Destination
	writer       buf.Writer
	id           uint16
	followup     bool
	hasError     bool
	transferType protocol.TransferType
	globalID     [8]byte
	inbound      *session.Inbound
	// dropped is the address of the first packet the writer dropped before
	// the session opened, the one dest stands for.
	dropped *net.Destination
}

func NewWriter(id uint16, dest net.Destination, writer buf.Writer, transferType protocol.TransferType, globalID [8]byte, inbound *session.Inbound) *Writer {
	return &Writer{
		id:           id,
		dest:         dest,
		writer:       writer,
		followup:     false,
		transferType: transferType,
		globalID:     globalID,
		inbound:      inbound,
	}
}

func NewResponseWriter(id uint16, writer buf.Writer, transferType protocol.TransferType) *Writer {
	return &Writer{
		id:           id,
		writer:       writer,
		followup:     true,
		transferType: transferType,
	}
}

func (w *Writer) getNextFrameMeta() FrameMetadata {
	meta := FrameMetadata{
		SessionID: w.id,
		Target:    w.dest,
		GlobalID:  w.globalID,
		Inbound:   w.inbound,
	}

	if w.followup {
		meta.SessionStatus = SessionStatusKeep
	} else {
		w.followup = true
		meta.SessionStatus = SessionStatusNew
	}

	return meta
}

func (w *Writer) writeMetaOnly() error {
	meta := w.getNextFrameMeta()
	b := buf.New()
	if err := meta.WriteTo(b); err != nil {
		return err
	}
	return w.writer.WriteMultiBuffer(buf.MultiBuffer{b})
}

func writeMetaWithFrame(writer buf.Writer, meta FrameMetadata, data buf.MultiBuffer) error {
	frame := buf.New()
	if len(data) == 1 {
		frame.UDP = data[0].UDP
	}
	if err := meta.WriteTo(frame); err != nil {
		return err
	}
	if _, err := serial.WriteUint16(frame, uint16(data.Len())); err != nil {
		return err
	}

	mb2 := make(buf.MultiBuffer, 0, len(data)+1)
	mb2 = append(mb2, frame)
	mb2 = append(mb2, data...)
	return writer.WriteMultiBuffer(mb2)
}

func (w *Writer) writeData(mb buf.MultiBuffer) error {
	meta := w.getNextFrameMeta()
	meta.Option.Set(OptionData)
	// The server sends the packet of the frame that opens the session to the
	// frame's target, which stands for the session's first packet. When that
	// packet was dropped and this one goes elsewhere, the frame takes this
	// packet's address. Otherwise the target stays, even where it is not the
	// packet's address: sniffing's destOverride and FakeDNS put a domain there.
	if meta.SessionStatus == SessionStatusNew && w.dropped != nil && len(mb) == 1 && mb[0].UDP != nil &&
		!sameDestination(*mb[0].UDP, *w.dropped) {
		meta.Target.Address = mb[0].UDP.Address
		meta.Target.Port = mb[0].UDP.Port
	}

	return writeMetaWithFrame(w.writer, meta, mb)
}

// WriteMultiBuffer implements buf.Writer.
func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)

	if mb.IsEmpty() {
		return w.writeMetaOnly()
	}

	for !mb.IsEmpty() {
		var chunk buf.MultiBuffer
		if w.transferType == protocol.TransferTypeStream {
			mb, chunk = buf.SplitSize(mb, 8*1024)
		} else {
			mb2, b := buf.SplitFirst(mb)
			mb = mb2
			if b.Len() > buf.Size {
				// An older Xray reader ends the connection on a packet
				// above buf.Size, so the writer drops such a packet, as
				// the XUDP writer drops its own.
				w.noteDropped(b)
				b.Release()
				continue
			}
			chunk = buf.MultiBuffer{b}
		}
		if err := w.writeData(chunk); err != nil {
			return err
		}
	}

	return nil
}

// noteDropped records the address of a packet dropped before the session
// opened, if it is the first such packet.
func (w *Writer) noteDropped(b *buf.Buffer) {
	if w.followup || w.dropped != nil || b.UDP == nil {
		return
	}
	// b.UDP can point into b's pooled metadata, which the next packet reuses.
	dropped := *b.UDP
	dropped.Address = net.OwnedAddress(dropped.Address)
	w.dropped = &dropped
}

func sameDestination(a, b net.Destination) bool {
	return a.Network == b.Network && a.Port == b.Port && net.AddressEqual(a.Address, b.Address)
}

// Close implements common.Closable.
func (w *Writer) Close() error {
	meta := FrameMetadata{
		SessionID:     w.id,
		SessionStatus: SessionStatusEnd,
	}
	if w.hasError {
		meta.Option.Set(OptionError)
	}

	frame := buf.New()
	common.Must(meta.WriteTo(frame))

	w.writer.WriteMultiBuffer(buf.MultiBuffer{frame})
	return nil
}
