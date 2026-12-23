package inbound

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

const (
	responseOpen int32 = iota
	responseFinished
	responseBroken
	responseIdle
)

// responseWriter writes the response of a request and ends it on the wire as
// it ended (docs/FORK.md): the outbound finishes it with Close or breaks it
// off with Interrupt, or the idle timer cuts it. The first of them decides.
//
// Whoever ends the response does not wait for the client: the write that is
// under way ends it, or a goroutine does. The inbound waits for that (wait)
// before it gives the connection back, which closes it.
type responseWriter struct {
	conn   net.Conn
	header *buf.BufferedWriter // holds the response header until the first write
	body   buf.Writer          // encrypts into header
	signal bool                // a finished response ends with a termination chunk

	idle       *idleTimer
	uplinkOnly time.Duration
	// endRequest ends the whole request: with a response that is not
	// finished, and with a finished one that is empty, whose end the client
	// learns from the end of the connection, not from a chunk.
	endRequest context.CancelFunc

	state   atomic.Int32
	access  sync.Mutex // held while writing to the connection
	started bool
	ended   bool
	over    chan struct{} // closed with ended: nothing more is written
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
		w.end()
	}
	return err
}

func (w *responseWriter) writeLocked(mb buf.MultiBuffer) error {
	if w.ended || w.state.Load() != responseOpen {
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}
	if w.started {
		// The first write is the reply the timer waits for, not traffic
		// that keeps it waiting: the inbound before the sync wrote it
		// outside its timer.
		w.idle.update()
	}
	w.started = true
	err := w.body.WriteMultiBuffer(mb)
	if err != nil {
		w.header.Discard()
		w.endLocked()
	}
	return err
}

// Close implements common.Closable.
func (w *responseWriter) Close() error {
	w.decide(responseFinished)
	return nil
}

// Interrupt implements common.Interruptible.
func (w *responseWriter) Interrupt() {
	w.decide(responseBroken)
}

func (w *responseWriter) decide(state int32) {
	w.idle.check()
	if w.state.CompareAndSwap(responseOpen, state) {
		go w.end()
	}
}

// cut ends the request at its idle timeout. It closes the connection itself:
// a write to a client that stopped reading ends only with it.
func (w *responseWriter) cut() {
	if w.state.CompareAndSwap(responseOpen, responseIdle) {
		w.end() // writes nothing
	}
	w.endRequest()
	go w.conn.Close()
}

// end writes what ends the response, once it is decided how. It leaves that
// to the write under way if there is one.
func (w *responseWriter) end() {
	if !w.access.TryLock() {
		return
	}
	defer w.access.Unlock()
	if w.ended {
		return
	}
	defer w.endLocked()
	switch state := w.state.Load(); {
	case state == responseIdle:
		w.header.Discard()
	case state == responseFinished && w.started:
		if w.signal {
			_ = w.body.WriteMultiBuffer(nil)
		} else {
			// Still there if the chunk writer dropped all data.
			_ = w.header.Flush()
		}
		w.idle.reset(w.uplinkOnly)
	default:
		_ = w.header.Flush()
		w.endRequest()
	}
}

func (w *responseWriter) endLocked() {
	w.ended = true
	close(w.over)
}

// wait returns once the response has ended, or once ctx is done: at the idle
// timeout and when the user or the inbound is removed, which close the
// connection. An outbound that returned has ended the response or does so
// from a goroutine it left behind.
func (w *responseWriter) wait(ctx context.Context) {
	select {
	case <-w.over:
	case <-ctx.Done():
	}
}
