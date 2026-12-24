// SPDX-License-Identifier: MPL-2.0

package mplsmux

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

const closeTimeout = 30 * time.Second

type receiveChunk struct {
	buffer receiveBuffer
	offset int
}

type streamEnqueueResult uint8

const (
	streamEnqueueStopped streamEnqueueResult = iota
	streamEnqueueQueued
	streamEnqueueStalled
)

// Stream is one full-duplex logical connection carried by a Session.
type Stream struct {
	session *Session
	id      uint32

	readMu  sync.Mutex
	writeMu sync.Mutex
	stateMu sync.Mutex

	chunks            []receiveChunk
	buffered          int
	applicationOwned  bool // guarded by Session.streamsMu
	localWriteClosed  bool
	remoteWriteClosed bool
	localClosed       bool
	remoteClosed      bool
	sessionClosed     bool
	readChanged       chan struct{}
	writeChanged      chan struct{}
	bufferChanged     chan struct{}
	bufferWaiting     bool
	readDeadline      time.Time
	writeDeadline     time.Time
	writeResult       chan error
	// opened is when the open frame of a remote stream arrived.
	opened time.Time
}

func newStream(session *Session, streamID uint32) *Stream {
	return &Stream{
		session:       session,
		id:            streamID,
		readChanged:   make(chan struct{}, 1),
		writeChanged:  make(chan struct{}, 1),
		bufferChanged: make(chan struct{}, 1),
		writeResult:   make(chan error, 1),
	}
}

// ID returns the stream identifier used on the carrier.
func (s *Stream) ID() uint32 {
	return s.id
}

// OpenedAt returns when the open frame of a remote stream arrived, which may
// be before the stream was accepted (Config.AcceptOnFirstData); zero for a
// stream this side opened.
func (s *Stream) OpenedAt() time.Time {
	return s.opened
}

func (s *Stream) Read(destination []byte) (int, error) {
	if len(destination) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		s.stateMu.Lock()
		if deadlineExpired(s.readDeadline) {
			s.stateMu.Unlock()
			return 0, ErrTimeout
		}
		if len(s.chunks) > 0 {
			chunk := &s.chunks[0]
			count := copy(destination, chunk.buffer.data(chunk.offset))
			chunk.offset += count
			s.buffered -= count
			var released receiveBuffer
			if chunk.offset == chunk.buffer.Len() {
				released = chunk.buffer
				s.chunks[0] = receiveChunk{}
				if len(s.chunks) == 1 {
					s.chunks = s.chunks[:0]
				} else {
					s.chunks = s.chunks[1:]
				}
			}
			if s.bufferWaiting {
				s.bufferWaiting = false
				notify(s.bufferChanged)
			}
			s.stateMu.Unlock()
			s.session.releaseReceive(count)
			if !released.IsEmpty() {
				releaseReceiveBuffer(released)
			}
			return count, nil
		}
		if s.localClosed {
			s.stateMu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if s.remoteClosed || s.remoteWriteClosed {
			s.stateMu.Unlock()
			return 0, io.EOF
		}
		if s.sessionClosed {
			s.stateMu.Unlock()
			return 0, s.session.terminalError()
		}
		changed := s.readChanged
		deadline := s.readDeadline
		s.stateMu.Unlock()

		deadlineChannel, stopTimer := deadlineSignal(deadline)
		select {
		case <-changed:
			stopTimer()
		case <-deadlineChannel:
			stopTimer()
			return 0, ErrTimeout
		case <-s.session.done:
			stopTimer()
		}
	}
}

// ReadMultiBuffer transfers the next complete receive frame to Xray's buffer
// pipeline. Unlike an io.Reader adapter, it does not allocate a second payload
// buffer before an idle stream becomes readable.
func (s *Stream) ReadMultiBuffer() (buf.MultiBuffer, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		s.stateMu.Lock()
		if deadlineExpired(s.readDeadline) {
			s.stateMu.Unlock()
			return nil, ErrTimeout
		}
		if len(s.chunks) > 0 {
			chunk := s.chunks[0]
			count := chunk.buffer.Len() - chunk.offset
			s.chunks[0] = receiveChunk{}
			if len(s.chunks) == 1 {
				s.chunks = s.chunks[:0]
			} else {
				s.chunks = s.chunks[1:]
			}
			s.buffered -= count
			if s.bufferWaiting {
				s.bufferWaiting = false
				notify(s.bufferChanged)
			}
			s.stateMu.Unlock()
			s.session.releaseReceive(count)
			return chunk.buffer.multiBuffer(chunk.offset), nil
		}
		if s.localClosed {
			s.stateMu.Unlock()
			return nil, io.ErrClosedPipe
		}
		if s.remoteClosed || s.remoteWriteClosed {
			s.stateMu.Unlock()
			return nil, io.EOF
		}
		if s.sessionClosed {
			s.stateMu.Unlock()
			return nil, s.session.terminalError()
		}
		changed := s.readChanged
		deadline := s.readDeadline
		s.stateMu.Unlock()

		deadlineChannel, stopTimer := deadlineSignal(deadline)
		select {
		case <-changed:
			stopTimer()
		case <-deadlineChannel:
			stopTimer()
			return nil, ErrTimeout
		case <-s.session.done:
			stopTimer()
		}
	}
}

func (s *Stream) Write(source []byte) (int, error) {
	if len(source) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	written := 0
	for len(source) > 0 {
		frameSize := len(source)
		if frameSize > s.session.config.MaxFrameSize {
			frameSize = s.session.config.MaxFrameSize
		}
		if err := s.session.submitWithStateResult(frameData, s.id, source[:frameSize], s.writeState, s.writeResult); err != nil {
			s.retireWriteResult(err)
			return written, err
		}
		written += frameSize
		source = source[frameSize:]
	}
	return written, nil
}

// retireWriteResult replaces the completion channel of a frame that was given
// up. Its carrier write may still complete, and a later submit must not take
// that result for its own.
func (s *Stream) retireWriteResult(err error) {
	if err == ErrTimeout || err == io.ErrClosedPipe {
		s.writeResult = make(chan error, 1)
	}
}

func (s *Stream) writeState() (time.Time, <-chan struct{}, error) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	switch {
	case s.localClosed || s.localWriteClosed:
		return s.writeDeadline, s.writeChanged, io.ErrClosedPipe
	case s.remoteClosed:
		return s.writeDeadline, s.writeChanged, io.EOF
	case s.sessionClosed:
		return s.writeDeadline, s.writeChanged, s.session.terminalError()
	default:
		return s.writeDeadline, s.writeChanged, nil
	}
}

func (s *Stream) CloseWrite() error {
	if !s.session.config.LogicalHalfClose {
		return io.ErrClosedPipe
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.stateMu.Lock()
	if s.localClosed || s.localWriteClosed {
		s.stateMu.Unlock()
		return io.ErrClosedPipe
	}
	if s.remoteClosed {
		s.stateMu.Unlock()
		return io.EOF
	}
	deadline := s.writeDeadline
	signalDeadline := time.Now().Add(closeTimeout)
	if deadline.IsZero() || signalDeadline.Before(deadline) {
		deadline = signalDeadline
	}
	s.stateMu.Unlock()
	state := func() (time.Time, <-chan struct{}, error) {
		_, changed, err := s.writeState()
		return deadline, changed, err
	}
	if err := s.session.submitWithStateResult(frameHalfClose, s.id, nil, state, s.writeResult); err != nil {
		s.retireWriteResult(err)
		return err
	}
	s.stateMu.Lock()
	s.localWriteClosed = true
	notify(s.writeChanged)
	s.stateMu.Unlock()
	return nil
}

// Close ends the stream and tells the peer. It ends a Write or CloseWrite in
// progress, which then waits for a carrier that may be stuck, and does not
// wait for that carrier itself.
func (s *Stream) Close() error {
	s.stateMu.Lock()
	if s.localClosed {
		s.stateMu.Unlock()
		return io.ErrClosedPipe
	}
	s.localWriteClosed = true
	s.localClosed = true
	queued, queuedBytes := s.drainLocked()
	deadline := s.writeDeadline
	signalDeadline := time.Now().Add(closeTimeout)
	if deadline.IsZero() || signalDeadline.Before(deadline) {
		deadline = signalDeadline
	}
	// Asked before the notification: the write it ends may release the lock
	// at once.
	writing := !s.writeMu.TryLock()
	s.notifyAllLocked()
	s.stateMu.Unlock()

	for _, chunk := range queued {
		releaseReceiveBuffer(chunk.buffer)
	}
	s.session.releaseReceive(queuedBytes)

	var err error
	if writing {
		s.writeMu.Lock()
		err = s.session.scheduleClose(s.id)
	} else {
		err = s.session.submitClose(s.id, deadline, s.writeResult)
	}
	s.writeMu.Unlock()
	s.session.removeStream(s.id)
	if s.session.IsClosed() {
		return nil
	}
	return err
}

func (s *Stream) LogicalHalfCloseEnabled() bool { return s.session.config.LogicalHalfClose }

func (s *Stream) LocalAddr() net.Addr  { return s.session.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.session.RemoteAddr() }

func (s *Stream) SetDeadline(deadline time.Time) error {
	s.stateMu.Lock()
	s.readDeadline = deadline
	s.writeDeadline = deadline
	notify(s.readChanged)
	notify(s.writeChanged)
	s.stateMu.Unlock()
	return nil
}

func (s *Stream) SetReadDeadline(deadline time.Time) error {
	s.stateMu.Lock()
	s.readDeadline = deadline
	notify(s.readChanged)
	s.stateMu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(deadline time.Time) error {
	s.stateMu.Lock()
	s.writeDeadline = deadline
	notify(s.writeChanged)
	s.stateMu.Unlock()
	return nil
}

func (s *Stream) acceptsData() bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return !s.remoteWriteClosed && !s.remoteClosed && !s.localClosed && !s.sessionClosed
}

func (s *Stream) enqueue(buffer receiveBuffer) bool {
	return s.enqueueWithTimeout(buffer, 0) == streamEnqueueQueued
}

func (s *Stream) enqueueWithTimeout(buffer receiveBuffer, timeout time.Duration) streamEnqueueResult {
	bufferSize := buffer.Len()
	var timeoutChannel <-chan time.Time
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		s.stateMu.Lock()
		if s.localClosed || s.remoteClosed || s.remoteWriteClosed || s.sessionClosed {
			s.stateMu.Unlock()
			return streamEnqueueStopped
		}
		if s.buffered+bufferSize <= s.session.config.MaxStreamBuffer {
			s.chunks = append(s.chunks, receiveChunk{buffer: buffer})
			s.buffered += bufferSize
			notify(s.readChanged)
			s.stateMu.Unlock()
			return streamEnqueueQueued
		}
		s.bufferWaiting = true
		changed := s.bufferChanged
		s.stateMu.Unlock()
		if timer == nil && timeout > 0 {
			timer = time.NewTimer(timeout)
			timeoutChannel = timer.C
		}
		select {
		case <-changed:
		case <-s.session.done:
			return streamEnqueueStopped
		case <-timeoutChannel:
			return streamEnqueueStalled
		}
	}
}

func (s *Stream) closeOnReceiveOverflow() ([]receiveChunk, int, bool) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.localClosed {
		return nil, 0, false
	}
	s.localClosed = true
	queued, queuedBytes := s.drainLocked()
	s.notifyAllLocked()
	return queued, queuedBytes, true
}

// Abort discards unread data and schedules a close frame without waiting for
// the carrier writer. It is used by bounded server admission and receive-stall
// cleanup paths where blocking the carrier would retain unrelated streams. A
// close frame that finds the write queue full waits in a bounded backlog that
// the writer sends next; only a full backlog fails the session.
func (s *Stream) Abort() error {
	queued, queuedBytes, closed := s.closeOnReceiveOverflow()
	for _, chunk := range queued {
		releaseReceiveBuffer(chunk.buffer)
	}
	s.session.releaseReceive(queuedBytes)
	if !closed {
		return nil
	}
	s.session.removeStream(s.id)
	return s.session.scheduleClose(s.id)
}

// ClosedByPeer reports a stream the peer closed on a carrier that is open.
// The end of the carrier can end a write with io.EOF too.
func (s *Stream) ClosedByPeer() bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.remoteClosed && !s.session.IsClosed()
}

func (s *Stream) remoteWriteStopped() {
	s.stateMu.Lock()
	if !s.remoteWriteClosed {
		s.remoteWriteClosed = true
		notify(s.readChanged)
	}
	s.stateMu.Unlock()
}

func (s *Stream) remoteStopped() {
	s.stateMu.Lock()
	s.remoteClosed = true
	s.notifyAllLocked()
	s.stateMu.Unlock()
}

func (s *Stream) sessionStopped() {
	s.stateMu.Lock()
	if !s.sessionClosed {
		s.sessionClosed = true
		s.notifyAllLocked()
	}
	s.stateMu.Unlock()
}

func (s *Stream) sessionStoppedAndDrain() {
	s.stateMu.Lock()
	if !s.sessionClosed {
		s.sessionClosed = true
		s.notifyAllLocked()
	}
	queued, queuedBytes := s.drainLocked()
	s.stateMu.Unlock()

	for _, chunk := range queued {
		releaseReceiveBuffer(chunk.buffer)
	}
	s.session.releaseReceive(queuedBytes)
}

func (s *Stream) drainLocked() ([]receiveChunk, int) {
	chunks := s.chunks
	bytes := s.buffered
	s.chunks = nil
	s.buffered = 0
	return chunks, bytes
}

func (s *Stream) notifyAllLocked() {
	notify(s.readChanged)
	notify(s.writeChanged)
	notify(s.bufferChanged)
}

func notify(channel chan<- struct{}) {
	select {
	case channel <- struct{}{}:
	default:
	}
}

var _ net.Conn = (*Stream)(nil)
