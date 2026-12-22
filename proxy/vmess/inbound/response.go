package inbound

import (
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// responseEndTimeout bounds the write that ends a response, like the one of
// crypto/tls for a close_notify: whoever closes the writer is cleaning up and
// must not wait for a client that stopped reading.
const responseEndTimeout = 5 * time.Second

const (
	responseOpen int32 = iota
	responseFinished
	responseBroken
	responseCanceled
)

// responseWriter writes the response of a request and ends it as the outbound
// did (docs/FORK.md): Close is a finished response, Interrupt a broken one
// and Cancel one that the outbound gave up, as at its idle timeout. The first
// of them decides.
type responseWriter struct {
	conn   net.Conn
	header *buf.BufferedWriter // holds the response header until the first write
	body   buf.Writer          // encrypts into header
	signal bool                // a finished response ends with a termination chunk
	// endRequest ends a request whose finished response is empty: the client
	// learns that from the end of the connection, not from a chunk.
	endRequest func()

	state   atomic.Int32
	access  sync.Mutex // held while writing to the connection
	started bool
	ended   bool
}

// WriteMultiBuffer implements buf.Writer.
func (w *responseWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if mb.IsEmpty() {
		// body writes an empty batch as the termination chunk.
		buf.ReleaseMulti(mb)
		return nil
	}
	w.access.Lock()
	err := w.writeLocked(mb)
	w.access.Unlock()
	if w.state.Load() != responseOpen {
		_ = w.end()
	}
	return err
}

func (w *responseWriter) writeLocked(mb buf.MultiBuffer) error {
	if w.ended || w.state.Load() != responseOpen {
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}
	w.started = true
	err := w.body.WriteMultiBuffer(mb)
	if err != nil {
		w.ended = true
		w.header.Discard()
	}
	return err
}

// Close implements common.Closable.
func (w *responseWriter) Close() error {
	w.state.CompareAndSwap(responseOpen, responseFinished)
	return w.end()
}

// Interrupt implements common.Interruptible. It writes nothing: the request
// ends with it, and release sends what is left to send.
func (w *responseWriter) Interrupt() {
	w.state.CompareAndSwap(responseOpen, responseBroken)
}

// Cancel implements the writer side of buf.CancelWriter.
func (w *responseWriter) Cancel() {
	w.state.CompareAndSwap(responseOpen, responseCanceled)
}

// release ends a response that the outbound left open, once the request is
// over.
func (w *responseWriter) release() {
	w.Interrupt()
	_ = w.end()
}

// end writes what ends the response, once. It does not wait for a write in
// flight, which may be stuck on a client that does not read: that write ends
// the response itself when it is done.
func (w *responseWriter) end() error {
	if !w.access.TryLock() {
		return nil
	}
	defer w.access.Unlock()
	if w.ended {
		return nil
	}
	w.ended = true
	state := w.state.Load()
	if state == responseCanceled {
		w.header.Discard()
		return nil
	}
	timeout := time.AfterFunc(responseEndTimeout, func() { _ = w.conn.Close() })
	defer timeout.Stop()
	if state == responseFinished && w.started && w.signal {
		return w.body.WriteMultiBuffer(nil)
	}
	// The header is still there if no data went out, also when the chunk
	// writer dropped what there was.
	err := w.header.Flush()
	if state == responseFinished && !w.started {
		w.endRequest()
	}
	return err
}
