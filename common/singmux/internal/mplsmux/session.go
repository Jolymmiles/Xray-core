// SPDX-License-Identifier: MPL-2.0

package mplsmux

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	acceptBacklog = 512
	writeBacklog  = 256
	// pendingCloseLimit bounds the close frames that wait for a full write
	// queue (Stream.Abort); one stream adds at most one.
	pendingCloseLimit = 4096
)

type outboundFrame struct {
	encoded []byte
	result  chan error
}

type Session struct {
	conn   io.ReadWriteCloser
	config Config
	client bool

	nextStreamID   atomic.Uint32
	streamsMu      sync.Mutex
	streams        map[uint32]*Stream
	accepts        chan *Stream
	acceptSubmitMu sync.Mutex

	writeQueue chan outboundFrame
	// submitMu orders submitters against fail: each holds it for reading, also
	// while it waits for a queue slot, and fail takes it once done is closed.
	submitMu sync.RWMutex

	pendingMu     sync.Mutex
	pendingCloses []uint32
	pendingSignal chan struct{}

	done      chan struct{}
	closeOnce sync.Once
	loops     sync.WaitGroup
	errorMu   sync.Mutex
	lastError error

	receiveMu      sync.Mutex
	receiveUsed    int
	receiveChanged chan struct{}

	acceptMu       sync.Mutex
	acceptDeadline time.Time
	acceptChanged  chan struct{}

	lastReceive atomic.Int64
	readHeader  [frameHeaderSize]byte

	// pendingOpens holds the remote opens that wait for their first data
	// frame (Config.AcceptOnFirstData), each with the time it arrived, and
	// pendingTimer refuses those that waited too long; both are guarded by
	// streamsMu. The timer runs only while an open waits.
	pendingOpens map[uint32]time.Time
	pendingTimer *time.Timer
}

func newSession(conn io.ReadWriteCloser, config *Config, client bool) (*Session, error) {
	if conn == nil {
		return nil, errors.New("SMUX connection is required")
	}
	if config == nil {
		config = DefaultConfig()
	}
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	session := &Session{
		conn:           conn,
		config:         *config,
		client:         client,
		streams:        make(map[uint32]*Stream),
		accepts:        make(chan *Stream, acceptBacklog),
		writeQueue:     make(chan outboundFrame, writeBacklog),
		pendingSignal:  make(chan struct{}, 1),
		done:           make(chan struct{}),
		receiveChanged: make(chan struct{}, 1),
		acceptChanged:  make(chan struct{}),
	}
	if client {
		session.nextStreamID.Store(1)
	}
	if !session.config.KeepAliveDisabled {
		session.lastReceive.Store(time.Now().UnixNano())
	}
	loopCount := 2
	if !session.config.KeepAliveDisabled {
		loopCount++
	}
	session.loops.Add(loopCount)
	go func() {
		defer session.loops.Done()
		session.writeLoop()
	}()
	go func() {
		defer session.loops.Done()
		session.readLoop()
	}()
	if !session.config.KeepAliveDisabled {
		go func() {
			defer session.loops.Done()
			session.keepaliveLoop()
		}()
	}
	return session, nil
}

func (s *Session) OpenStream() (*Stream, error) {
	stream, err := s.newOutboundStream()
	if err != nil {
		return nil, err
	}
	s.streamsMu.Lock()
	s.streams[stream.id] = stream
	s.streamsMu.Unlock()
	return s.finishOutboundStream(stream)
}

// OpenStreamWithAccounting atomically transfers one pending pool reservation
// to the published stream count before the potentially blocking carrier write.
func (s *Session) OpenStreamWithAccounting(accounted func(publish func())) (*Stream, error) {
	if accounted == nil {
		return nil, errors.New("SMUX stream accounting callback is required")
	}
	stream, err := s.newOutboundStream()
	if err != nil {
		return nil, err
	}
	accounted(func() {
		s.streamsMu.Lock()
		s.streams[stream.id] = stream
		s.streamsMu.Unlock()
	})
	return s.finishOutboundStream(stream)
}

func (s *Session) newOutboundStream() (*Stream, error) {
	if s.IsClosed() {
		return nil, s.terminalError()
	}
	streamID := s.nextStreamID.Add(2)
	if streamID < 2 {
		return nil, errors.New("SMUX stream ID space exhausted")
	}
	return newStream(s, streamID), nil
}

func (s *Session) finishOutboundStream(stream *Stream) (*Stream, error) {
	if err := s.submitResult(frameOpen, stream.id, nil, time.Time{}, stream.writeResult); err != nil {
		s.removeStream(stream.id)
		stream.sessionStoppedAndDrain()
		return nil, err
	}
	s.streamsMu.Lock()
	if s.streams[stream.id] != stream || s.IsClosed() {
		s.streamsMu.Unlock()
		stream.sessionStoppedAndDrain()
		return nil, s.terminalError()
	}
	stream.applicationOwned = true
	s.streamsMu.Unlock()
	return stream, nil
}

func (s *Session) Open() (io.ReadWriteCloser, error) {
	return s.OpenStream()
}

func (s *Session) AcceptStream() (*Stream, error) {
	for {
		if s.IsClosed() {
			return nil, s.terminalError()
		}
		deadline, changed := s.acceptState()
		if deadlineExpired(deadline) {
			return nil, ErrTimeout
		}
		deadlineChannel, stopTimer := deadlineSignal(deadline)
		select {
		case stream := <-s.accepts:
			stopTimer()
			s.streamsMu.Lock()
			if s.IsClosed() {
				s.streamsMu.Unlock()
				return nil, s.terminalError()
			}
			if s.streams[stream.id] != stream {
				s.streamsMu.Unlock()
				continue
			}
			stream.applicationOwned = true
			s.streamsMu.Unlock()
			return stream, nil
		case <-changed:
			stopTimer()
			continue
		case <-deadlineChannel:
			stopTimer()
			return nil, ErrTimeout
		case <-s.done:
			stopTimer()
			return nil, s.terminalError()
		}
	}
}

func (s *Session) Accept() (io.ReadWriteCloser, error) {
	return s.AcceptStream()
}

func (s *Session) Close() error {
	s.fail(io.ErrClosedPipe)
	s.loops.Wait()
	return nil
}

func (s *Session) CloseChan() <-chan struct{} {
	return s.done
}

func (s *Session) IsClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *Session) NumStreams() int {
	if s.IsClosed() {
		return 0
	}
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	return len(s.streams)
}

func (s *Session) SetDeadline(deadline time.Time) error {
	s.acceptMu.Lock()
	s.acceptDeadline = deadline
	close(s.acceptChanged)
	s.acceptChanged = make(chan struct{})
	s.acceptMu.Unlock()
	return nil
}

func (s *Session) LocalAddr() net.Addr {
	if connection, ok := s.conn.(interface{ LocalAddr() net.Addr }); ok {
		return connection.LocalAddr()
	}
	return nil
}

func (s *Session) RemoteAddr() net.Addr {
	if connection, ok := s.conn.(interface{ RemoteAddr() net.Addr }); ok {
		return connection.RemoteAddr()
	}
	return nil
}

func (s *Session) writeLoop() {
	for {
		select {
		case request := <-s.writeQueue:
			err := s.writeFrame(request.encoded)
			releaseFrameBuffer(request.encoded)
			request.result <- err
			if err != nil {
				s.fail(err)
				s.failQueuedWrites(err)
				return
			}
		case <-s.pendingSignal:
			if err := s.writePendingCloses(); err != nil {
				s.fail(err)
				s.failQueuedWrites(err)
				return
			}
		case <-s.done:
			s.failQueuedWrites(s.terminalError())
			return
		}
	}
}

func (s *Session) writeFrame(encoded []byte) error {
	for len(encoded) > 0 {
		written, err := s.conn.Write(encoded)
		if written > 0 {
			encoded = encoded[written:]
		}
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *Session) submitResult(command frameCommand, streamID uint32, payload []byte, deadline time.Time, result chan error) error {
	return s.submitWithStateResult(command, streamID, payload, func() (time.Time, <-chan struct{}, error) {
		return deadline, nil, nil
	}, result)
}

func (s *Session) trySubmitControl(command frameCommand, streamID uint32) bool {
	encoded := acquireFrameBuffer(frameHeaderSize)
	encodeFrameHeader((*[frameHeaderSize]byte)(encoded), command, streamID, 0)
	request := outboundFrame{encoded: encoded, result: make(chan error, 1)}

	s.submitMu.RLock()
	defer s.submitMu.RUnlock()
	if s.IsClosed() {
		releaseFrameBuffer(encoded)
		return false
	}
	select {
	case s.writeQueue <- request:
		return true
	default:
		releaseFrameBuffer(encoded)
		return false
	}
}

// queueClose records a close frame that found the write queue full; the write
// loop sends it after the frame it is writing. It reports false once
// pendingCloseLimit frames wait.
func (s *Session) queueClose(streamID uint32) bool {
	s.pendingMu.Lock()
	if len(s.pendingCloses) >= pendingCloseLimit {
		s.pendingMu.Unlock()
		return false
	}
	s.pendingCloses = append(s.pendingCloses, streamID)
	s.pendingMu.Unlock()
	notify(s.pendingSignal)
	return true
}

// writePendingCloses writes the waiting close frames in one carrier write.
func (s *Session) writePendingCloses() error {
	s.pendingMu.Lock()
	pending := s.pendingCloses
	s.pendingCloses = nil
	s.pendingMu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	encoded := make([]byte, len(pending)*frameHeaderSize)
	for index, streamID := range pending {
		encodeFrameHeader((*[frameHeaderSize]byte)(encoded[index*frameHeaderSize:]), frameClose, streamID, 0)
	}
	return s.writeFrame(encoded)
}

// submitClose writes the close frame of a stream before the deadline. A frame
// the full write queue did not take by then goes out with scheduleClose: the
// peer has to learn that the stream ended, or it keeps the stream until the
// carrier ends.
func (s *Session) submitClose(streamID uint32, deadline time.Time, result chan error) error {
	state := func() (time.Time, <-chan struct{}, error) { return deadline, nil, nil }
	request, err := s.enqueue(frameClose, streamID, nil, state, result)
	if err == ErrTimeout {
		return s.scheduleClose(streamID)
	}
	if err != nil {
		return err
	}
	return s.awaitWrite(request, state)
}

// scheduleClose hands a close frame to the writer without waiting: it takes a
// free queue slot, or else joins the backlog. Only a full backlog fails the
// session.
func (s *Session) scheduleClose(streamID uint32) error {
	if s.IsClosed() || s.trySubmitControl(frameClose, streamID) || s.queueClose(streamID) {
		return nil
	}
	s.fail(ErrControlQueueFull)
	return ErrControlQueueFull
}

func (s *Session) submitWithStateResult(command frameCommand, streamID uint32, payload []byte, state func() (time.Time, <-chan struct{}, error), result chan error) error {
	request, err := s.enqueue(command, streamID, payload, state, result)
	if err != nil {
		return err
	}
	return s.awaitWrite(request, state)
}

// enqueue puts one frame into the write queue. After an error the frame is
// not queued.
func (s *Session) enqueue(command frameCommand, streamID uint32, payload []byte, state func() (time.Time, <-chan struct{}, error), result chan error) (outboundFrame, error) {
	// A timed-out or failed submit may return while the writer is still finishing
	// the queued frame. Give the writer private storage so callers may immediately
	// reuse their buffer without racing the carrier write.
	encoded := acquireFrameBuffer(frameHeaderSize + len(payload))
	encodeFrameHeader((*[frameHeaderSize]byte)(encoded[:frameHeaderSize]), command, streamID, len(payload))
	copy(encoded[frameHeaderSize:], payload)
	request := outboundFrame{encoded: encoded, result: result}
	for {
		deadline, changed, err := state()
		if err != nil {
			releaseFrameBuffer(encoded)
			return outboundFrame{}, err
		}
		if deadlineExpired(deadline) {
			releaseFrameBuffer(encoded)
			return outboundFrame{}, ErrTimeout
		}
		deadlineChannel, stopTimer := deadlineSignal(deadline)
		s.submitMu.RLock()
		if s.IsClosed() {
			s.submitMu.RUnlock()
			stopTimer()
			releaseFrameBuffer(encoded)
			return outboundFrame{}, s.terminalError()
		}
		select {
		case s.writeQueue <- request:
			s.submitMu.RUnlock()
			stopTimer()
			return request, nil
		case <-deadlineChannel:
			s.submitMu.RUnlock()
			stopTimer()
			releaseFrameBuffer(encoded)
			return outboundFrame{}, ErrTimeout
		case <-changed:
			s.submitMu.RUnlock()
			stopTimer()
		case <-s.done:
			s.submitMu.RUnlock()
			stopTimer()
			releaseFrameBuffer(encoded)
			return outboundFrame{}, s.terminalError()
		}
	}
}

// awaitWrite waits for the carrier write of a queued frame. After ErrTimeout,
// and after io.ErrClosedPipe for a stream closed here, the frame may still be
// written, and the caller retires its result channel.
func (s *Session) awaitWrite(request outboundFrame, state func() (time.Time, <-chan struct{}, error)) error {
	for {
		// Once a frame is queued, its carrier write decides whether those bytes
		// were accepted. Prefer a concurrently completed write over the terminal
		// session error, while still letting Close unblock a stuck carrier.
		deadline, changed, err := state()
		if err == io.ErrClosedPipe && !s.IsClosed() {
			return err
		}
		deadlineChannel, stopTimer := deadlineSignal(deadline)
		select {
		case err := <-request.result:
			stopTimer()
			return err
		case <-deadlineChannel:
			stopTimer()
			return ErrTimeout
		case <-changed:
			stopTimer()
		case <-s.done:
			stopTimer()
			return <-request.result
		}
	}
}

func (s *Session) failQueuedWrites(err error) {
	for {
		select {
		case request := <-s.writeQueue:
			releaseFrameBuffer(request.encoded)
			request.result <- err
		default:
			return
		}
	}
}

func (s *Session) readLoop() {
	for {
		if _, err := io.ReadFull(s.conn, s.readHeader[:]); err != nil {
			s.fail(err)
			return
		}
		if !s.config.KeepAliveDisabled {
			s.lastReceive.Store(time.Now().UnixNano())
		}
		header, err := decodeFrameHeader(&s.readHeader)
		if err != nil || !s.validInboundFrame(header) {
			s.fail(ErrInvalidProtocol)
			return
		}
		switch header.command {
		case frameOpen:
			if s.config.AcceptOnFirstData && !s.client {
				s.holdRemoteOpen(header.streamID)
			} else {
				s.acceptRemoteStream(header.streamID)
			}
		case frameClose:
			if stream := s.lookupStream(header.streamID); stream != nil {
				stream.remoteStopped()
			} else if s.dropPendingOpen(header.streamID) {
				s.refuseRemoteOpen(header.streamID)
			}
		case frameHalfClose:
			if stream := s.lookupStream(header.streamID); stream != nil {
				stream.remoteWriteStopped()
			} else if s.dropPendingOpen(header.streamID) {
				// Its request can no longer come.
				s.refuseRemoteOpen(header.streamID)
			}
		case frameData:
			if header.length == 0 {
				continue
			}
			length := int(header.length)
			if !s.reserveReceive(length) {
				return
			}
			payload := acquireReceiveBuffer(length)
			if err := payload.readFullFrom(s.conn, length); err != nil {
				releaseReceiveBuffer(payload)
				s.releaseReceive(length)
				s.fail(err)
				return
			}
			stream := s.lookupStream(header.streamID)
			promoted := false
			if stream == nil {
				stream = s.promotePendingOpen(header.streamID)
				promoted = stream != nil
			}
			if stream == nil {
				releaseReceiveBuffer(payload)
				s.releaseReceive(length)
				continue
			}
			if !stream.acceptsData() {
				// Data after the peer's close is dropped; what came before
				// stays readable before EOF.
				releaseReceiveBuffer(payload)
				s.releaseReceive(length)
				continue
			}
			enqueueResult := stream.enqueueWithTimeout(payload, s.config.StreamStallTimeout)
			if enqueueResult == streamEnqueueQueued {
				if promoted {
					s.publishRemoteStream(stream)
				}
				continue
			}
			releaseReceiveBuffer(payload)
			s.releaseReceive(length)
			if enqueueResult == streamEnqueueStalled || promoted {
				if err := stream.Abort(); err != nil {
					return
				}
			}
		case frameKeepalive:
		}
	}
}

func (s *Session) acceptRemoteStream(streamID uint32) {
	s.acceptSubmitMu.Lock()
	defer s.acceptSubmitMu.Unlock()
	if s.IsClosed() {
		return
	}
	s.streamsMu.Lock()
	if _, exists := s.streams[streamID]; exists {
		s.streamsMu.Unlock()
		return
	}
	stream := newStream(s, streamID)
	stream.opened = time.Now()
	s.streams[streamID] = stream
	s.streamsMu.Unlock()
	select {
	case s.accepts <- stream:
	case <-s.done:
	}
}

// holdRemoteOpen records a remote open that waits for its first data frame
// (Config.AcceptOnFirstData), or refuses it past MaxPendingOpens.
func (s *Session) holdRemoteOpen(streamID uint32) {
	s.streamsMu.Lock()
	if s.IsClosed() {
		s.streamsMu.Unlock()
		return
	}
	if _, exists := s.streams[streamID]; exists {
		s.streamsMu.Unlock()
		return
	}
	if _, pending := s.pendingOpens[streamID]; pending {
		s.streamsMu.Unlock()
		return
	}
	if len(s.pendingOpens) >= s.config.MaxPendingOpens {
		s.streamsMu.Unlock()
		s.refuseRemoteOpen(streamID)
		return
	}
	if s.pendingOpens == nil {
		s.pendingOpens = make(map[uint32]time.Time)
	}
	s.pendingOpens[streamID] = time.Now()
	if s.pendingTimer == nil {
		s.pendingTimer = time.AfterFunc(s.config.PendingOpenTimeout, s.expirePendingOpens)
	}
	s.streamsMu.Unlock()
}

// promotePendingOpen turns a waiting open into a stream when its first data
// frame arrives. It returns nil for an ID that does not wait.
func (s *Session) promotePendingOpen(streamID uint32) *Stream {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	opened, pending := s.pendingOpens[streamID]
	if !pending {
		return nil
	}
	s.forgetPendingOpen(streamID)
	stream := newStream(s, streamID)
	stream.opened = opened
	s.streams[streamID] = stream
	return stream
}

// publishRemoteStream hands a promoted stream, its first data queued, to
// AcceptStream. A session that failed meanwhile drained the stream with its
// other private streams.
func (s *Session) publishRemoteStream(stream *Stream) {
	s.acceptSubmitMu.Lock()
	defer s.acceptSubmitMu.Unlock()
	if s.IsClosed() {
		return
	}
	select {
	case s.accepts <- stream:
	case <-s.done:
	}
}

// forgetPendingOpen deletes a waiting open, under streamsMu, and the map
// with its last entry: a map keeps its buckets when its entries go, about
// 80 bytes for each open it held at once.
func (s *Session) forgetPendingOpen(streamID uint32) {
	delete(s.pendingOpens, streamID)
	if len(s.pendingOpens) == 0 {
		s.pendingOpens = nil
	}
}

// dropPendingOpen forgets a waiting open and reports whether it waited.
func (s *Session) dropPendingOpen(streamID uint32) bool {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if _, pending := s.pendingOpens[streamID]; !pending {
		return false
	}
	s.forgetPendingOpen(streamID)
	return true
}

// refuseRemoteOpen sends the close frame of a remote stream that was never
// handed to the application, as Stream.Abort does.
func (s *Session) refuseRemoteOpen(streamID uint32) {
	if s.IsClosed() {
		return
	}
	if s.trySubmitControl(frameClose, streamID) || s.queueClose(streamID) {
		return
	}
	s.fail(ErrControlQueueFull)
}

// expirePendingOpens refuses the opens that waited PendingOpenTimeout for
// their data and runs again while others wait, at most eight times per
// timeout.
func (s *Session) expirePendingOpens() {
	timeout := s.config.PendingOpenTimeout
	now := time.Now()
	var expired []uint32
	s.streamsMu.Lock()
	s.pendingTimer = nil
	if s.IsClosed() {
		s.streamsMu.Unlock()
		return
	}
	var earliest time.Time
	for streamID, opened := range s.pendingOpens {
		if now.Sub(opened) >= timeout {
			delete(s.pendingOpens, streamID)
			expired = append(expired, streamID)
			continue
		}
		if earliest.IsZero() || opened.Before(earliest) {
			earliest = opened
		}
	}
	if earliest.IsZero() {
		s.pendingOpens = nil
	} else {
		s.pendingTimer = time.AfterFunc(max(earliest.Add(timeout).Sub(now), timeout/8), s.expirePendingOpens)
	}
	s.streamsMu.Unlock()
	for _, streamID := range expired {
		s.refuseRemoteOpen(streamID)
	}
}

func (s *Session) validInboundFrame(header frameHeader) bool {
	if header.command == frameKeepalive {
		return header.streamID == 0
	}
	if header.command == frameHalfClose {
		return s.config.LogicalHalfClose && header.streamID != 0 && header.length == 0
	}
	if header.streamID == 0 {
		return false
	}
	if header.command != frameOpen {
		return true
	}
	peerUsesOddIDs := !s.client
	return (header.streamID%2 == 1) == peerUsesOddIDs
}

func (s *Session) lookupStream(streamID uint32) *Stream {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	return s.streams[streamID]
}

func (s *Session) removeStream(streamID uint32) {
	s.streamsMu.Lock()
	delete(s.streams, streamID)
	s.streamsMu.Unlock()
}

func (s *Session) reserveReceive(size int) bool {
	if size > s.config.MaxReceiveBuffer {
		s.fail(ErrInvalidProtocol)
		return false
	}
	for {
		s.receiveMu.Lock()
		// The frame header is already consumed. Finish this valid frame before
		// applying backpressure, matching SMUX v1's bounded one-frame overshoot.
		if s.receiveUsed <= s.config.MaxReceiveBuffer {
			s.receiveUsed += size
			s.receiveMu.Unlock()
			return true
		}
		changed := s.receiveChanged
		s.receiveMu.Unlock()
		select {
		case <-changed:
		case <-s.done:
			return false
		}
	}
}

func (s *Session) releaseReceive(size int) {
	if size <= 0 {
		return
	}
	s.receiveMu.Lock()
	s.receiveUsed -= size
	if s.receiveUsed < 0 {
		s.receiveUsed = 0
	}
	notify(s.receiveChanged)
	s.receiveMu.Unlock()
}

func (s *Session) fail(err error) {
	if err == nil {
		err = io.ErrClosedPipe
	}
	s.closeOnce.Do(func() {
		s.errorMu.Lock()
		s.lastError = err
		s.errorMu.Unlock()
		close(s.done)
		_ = s.conn.Close()

		// Closing done wakes submitters parked on a full queue. The lock is a
		// barrier: after it is acquired no submitter can still transfer a frame
		// into writeQueue, so the final drain owns every frame left there.
		s.submitMu.Lock()
		s.submitMu.Unlock()
		s.failQueuedWrites(err)

		s.receiveMu.Lock()
		notify(s.receiveChanged)
		s.receiveMu.Unlock()
		s.acceptMu.Lock()
		close(s.acceptChanged)
		s.acceptChanged = make(chan struct{})
		s.acceptMu.Unlock()

		// Closing done wakes a producer blocked on a full accept backlog. This
		// barrier guarantees that no remote OPEN can publish after the drain.
		s.acceptSubmitMu.Lock()
		s.acceptSubmitMu.Unlock()
		for {
			select {
			case <-s.accepts:
			default:
				goto acceptsDrained
			}
		}

	acceptsDrained:
		var privateStreams []*Stream
		var applicationStreams []*Stream
		s.streamsMu.Lock()
		s.pendingOpens = nil
		if s.pendingTimer != nil {
			s.pendingTimer.Stop()
			s.pendingTimer = nil
		}
		for streamID, stream := range s.streams {
			if stream.applicationOwned {
				applicationStreams = append(applicationStreams, stream)
				continue
			}
			delete(s.streams, streamID)
			privateStreams = append(privateStreams, stream)
		}
		s.streamsMu.Unlock()
		for _, stream := range applicationStreams {
			stream.sessionStopped()
		}
		for _, stream := range privateStreams {
			stream.sessionStoppedAndDrain()
		}
	})
}

func (s *Session) terminalError() error {
	s.errorMu.Lock()
	defer s.errorMu.Unlock()
	if s.lastError == nil {
		return io.ErrClosedPipe
	}
	return s.lastError
}

func (s *Session) keepaliveLoop() {
	ticker := time.NewTicker(s.config.KeepAliveInterval)
	defer ticker.Stop()
	result := make(chan error, 1)
	for {
		select {
		case now := <-ticker.C:
			lastReceive := time.Unix(0, s.lastReceive.Load())
			if now.Sub(lastReceive) > s.config.KeepAliveTimeout {
				s.fail(ErrTimeout)
				return
			}
			// A heartbeat is only late once the peer-liveness window expires. Using
			// the (usually much shorter) send interval here makes a healthy session
			// fail merely because the writer or scheduler was delayed for one tick.
			if err := s.submitResult(frameKeepalive, 0, nil, now.Add(s.config.KeepAliveTimeout), result); err != nil {
				s.fail(err)
				return
			}
		case <-s.done:
			return
		}
	}
}

func (s *Session) acceptState() (time.Time, <-chan struct{}) {
	s.acceptMu.Lock()
	defer s.acceptMu.Unlock()
	return s.acceptDeadline, s.acceptChanged
}

// deadlineExpired reports a set deadline that has passed. An operation checks
// it before it takes buffered data or a free queue slot, as a net.Conn fails
// once its deadline passed even when it could proceed.
func deadlineExpired(deadline time.Time) bool {
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

func deadlineSignal(deadline time.Time) (<-chan time.Time, func()) {
	if deadline.IsZero() {
		return nil, func() {}
	}
	duration := time.Until(deadline)
	if duration < 0 {
		duration = 0
	}
	timer := time.NewTimer(duration)
	return timer.C, func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
}
