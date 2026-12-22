// SPDX-License-Identifier: MPL-2.0

package singmux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/singmux/internal/mplsmux"
)

const (
	// defaultMaxPendingHandshakes bounds the shared pool of an inbound: the
	// streams that wait for their stream request beyond their carrier's
	// reserved slots.
	defaultMaxPendingHandshakes = 512
	// defaultCarrierPendingHandshakes bounds the streams one carrier may keep
	// waiting for the rest of their request. It is as large as the shared
	// pool, as the one inbound-wide limit was before carriers had slots of
	// their own. The reserved slots, not this cap, keep other carriers
	// admitted. An SMUX stream takes a slot only with its first data
	// (defaultCarrierPendingOpens).
	defaultCarrierPendingHandshakes = defaultMaxPendingHandshakes
	// defaultCarrierReservedHandshakes is the number of pending handshakes
	// every carrier holds outside the shared pool, so that a carrier makes
	// progress while others hold the whole pool.
	defaultCarrierReservedHandshakes = 8
	// defaultCarrierPendingOpens bounds the opens of one SMUX carrier that
	// wait for their first data frame before they take a handshake slot
	// (mplsmux.Config.AcceptOnFirstData), an entry of a few dozen bytes each.
	// It is mplsmux's bound on queued close frames, so that a refused open
	// can always queue its close.
	defaultCarrierPendingOpens = 4096
)

type negotiatedStreamWriter struct {
	buf.Writer
	stream interface{ CloseWrite() error }
}

func (w *negotiatedStreamWriter) Close() error { return w.stream.CloseWrite() }

type Service struct {
	dispatcher                routing.Dispatcher
	presenceProvider          session.PresenceProvider
	carrierHandshakeTimeout   time.Duration
	streamHandshakeTimeout    time.Duration
	maxPendingHandshakes      int
	carrierPendingHandshakes  int
	carrierReservedHandshakes int
	handshakeSlotsOnce        sync.Once
	handshakeSlots            chan struct{}
	setBrutalOptions          func(net.Conn, uint64) error

	lifecycleOnce sync.Once
	lifecycleMu   sync.Mutex
	lifecycleCond *sync.Cond
	closing       bool
	carriers      map[*serviceCarrier]struct{}
	closeDone     chan struct{}
	closeErr      error
}

type serviceCarrier struct {
	net.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	closeOnce   sync.Once
	closeErr    error
	handlerMu   sync.Mutex
	handlerCond *sync.Cond
	stopping    bool
	handlers    int

	admissionMu        sync.Mutex
	pendingHandshakes  int
	reservedHandshakes int
}

func (c *serviceCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.handlerMu.Lock()
		c.stopping = true
		c.handlerMu.Unlock()
		// Cancel stream work before physical close makes the protocol loops exit
		// and NewConnection starts waiting for handlers.
		c.cancel()
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *serviceCarrier) beginHandler() bool {
	c.handlerMu.Lock()
	defer c.handlerMu.Unlock()
	if c.stopping {
		return false
	}
	c.handlers++
	return true
}

func (c *serviceCarrier) finishHandler() {
	c.handlerMu.Lock()
	c.handlers--
	c.handlerCond.Broadcast()
	c.handlerMu.Unlock()
}

func (c *serviceCarrier) waitHandlers() {
	c.handlerMu.Lock()
	for c.handlers != 0 {
		c.handlerCond.Wait()
	}
	c.handlerMu.Unlock()
}

func (s *Service) initLifecycle() {
	s.lifecycleOnce.Do(func() {
		s.lifecycleCond = sync.NewCond(&s.lifecycleMu)
		s.carriers = make(map[*serviceCarrier]struct{})
		s.closeDone = make(chan struct{})
	})
}

func (s *Service) admitCarrier(ctx context.Context, connection net.Conn) (*serviceCarrier, error) {
	s.initLifecycle()
	s.lifecycleMu.Lock()
	if s.closing {
		s.lifecycleMu.Unlock()
		closeErr := abnormalCloseError(connection.Close())
		return nil, errors.Join(net.ErrClosed, closeErr)
	}
	carrierCtx, cancel := context.WithCancel(ctx)
	carrier := &serviceCarrier{Conn: connection, ctx: carrierCtx, cancel: cancel}
	carrier.handlerCond = sync.NewCond(&carrier.handlerMu)
	s.carriers[carrier] = struct{}{}
	s.lifecycleMu.Unlock()
	return carrier, nil
}

func (s *Service) releaseCarrier(carrier *serviceCarrier) {
	_ = carrier.Close()
	carrier.waitHandlers()
	s.lifecycleMu.Lock()
	delete(s.carriers, carrier)
	s.lifecycleCond.Broadcast()
	s.lifecycleMu.Unlock()
}

// carrierHandshakeTimeout reports a carrier closed at its handshake deadline,
// with the error the handshake met.
func carrierHandshakeTimeout(cause error) error {
	return errors.Join(fmt.Errorf("SMUX carrier handshake: %w", os.ErrDeadlineExceeded), cause)
}

func abnormalCloseError(err error) error {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var abnormal []error
		for _, child := range joined.Unwrap() {
			if child = abnormalCloseError(child); child != nil {
				abnormal = append(abnormal, child)
			}
		}
		return errors.Join(abnormal...)
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		child := wrapped.Unwrap()
		filtered := abnormalCloseError(child)
		if filtered == nil {
			return nil
		}
		if errors.Is(child, net.ErrClosed) || errors.Is(child, io.ErrClosedPipe) {
			return filtered
		}
		return err
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}

// Close stops carrier admission, interrupts every admitted carrier, and waits
// until every NewConnection call has reached terminal completion.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.initLifecycle()
	s.lifecycleMu.Lock()
	if s.closing {
		done := s.closeDone
		s.lifecycleMu.Unlock()
		<-done
		return s.closeErr
	}
	s.closing = true
	carriers := make([]*serviceCarrier, 0, len(s.carriers))
	for carrier := range s.carriers {
		carriers = append(carriers, carrier)
	}
	s.lifecycleMu.Unlock()

	closeResults := make(chan error, len(carriers))
	for _, carrier := range carriers {
		go func() { closeResults <- abnormalCloseError(carrier.Close()) }()
	}
	var closeErrors []error
	for range carriers {
		if err := <-closeResults; err != nil {
			closeErrors = append(closeErrors, err)
		}
	}

	s.lifecycleMu.Lock()
	for len(s.carriers) != 0 {
		s.lifecycleCond.Wait()
	}
	s.closeErr = errors.Join(closeErrors...)
	close(s.closeDone)
	s.lifecycleMu.Unlock()
	return s.closeErr
}

func (s *Service) pendingHandshakeSlots() chan struct{} {
	s.handshakeSlotsOnce.Do(func() {
		limit := s.maxPendingHandshakes
		if limit <= 0 {
			limit = defaultMaxPendingHandshakes
		}
		s.handshakeSlots = make(chan struct{}, limit)
	})
	return s.handshakeSlots
}

// handshakeSlot is the admission a stream holds until its stream handshake
// ends: one of its carrier's reserved slots, or a slot of the shared pool.
type handshakeSlot struct {
	carrier *serviceCarrier
	shared  chan struct{}
}

// admitStream admits a new stream of the carrier without waiting. A carrier
// below its reserved slots is always admitted; above them it takes a slot of
// the shared pool. A carrier at its cap, or past its reserved slots while the
// pool is full, is refused.
func (s *Service) admitStream(carrier *serviceCarrier) (handshakeSlot, bool) {
	shared := s.pendingHandshakeSlots()
	limit, reserved := s.carrierHandshakeLimits()
	carrier.admissionMu.Lock()
	defer carrier.admissionMu.Unlock()
	if carrier.pendingHandshakes >= limit {
		return handshakeSlot{}, false
	}
	if carrier.reservedHandshakes < reserved {
		carrier.reservedHandshakes++
		carrier.pendingHandshakes++
		return handshakeSlot{carrier: carrier}, true
	}
	select {
	case shared <- struct{}{}:
		carrier.pendingHandshakes++
		return handshakeSlot{carrier: carrier, shared: shared}, true
	default:
		return handshakeSlot{}, false
	}
}

// release returns the slot. Each admitted slot is released exactly once.
func (slot handshakeSlot) release() {
	slot.carrier.admissionMu.Lock()
	defer slot.carrier.admissionMu.Unlock()
	slot.carrier.pendingHandshakes--
	if slot.shared == nil {
		slot.carrier.reservedHandshakes--
		return
	}
	<-slot.shared
}

func (s *Service) carrierHandshakeLimits() (limit, reserved int) {
	limit, reserved = s.carrierPendingHandshakes, s.carrierReservedHandshakes
	if limit <= 0 {
		limit = defaultCarrierPendingHandshakes
	}
	if reserved < 0 {
		reserved = 0
	}
	return limit, min(reserved, limit)
}

func NewService(dispatcher routing.Dispatcher) *Service {
	service := &Service{
		dispatcher:                dispatcher,
		carrierHandshakeTimeout:   handshakeTimeout,
		streamHandshakeTimeout:    handshakeTimeout,
		maxPendingHandshakes:      defaultMaxPendingHandshakes,
		carrierPendingHandshakes:  defaultCarrierPendingHandshakes,
		carrierReservedHandshakes: defaultCarrierReservedHandshakes,
		setBrutalOptions:          SetBrutalOptions,
	}
	if source, ok := dispatcher.(session.PresenceProviderSource); ok {
		service.presenceProvider = source.PresenceProvider()
	}
	return service
}

func (s *Service) NewConnection(ctx context.Context, connection net.Conn) error {
	if connection == nil {
		return errors.New("SMUX carrier connection is required")
	}
	if s == nil || s.dispatcher == nil {
		_ = connection.Close()
		return errors.New("SMUX dispatcher is required")
	}
	parentCtx := ctx
	carrier, err := s.admitCarrier(parentCtx, connection)
	if err != nil {
		return err
	}
	defer s.releaseCarrier(carrier)
	connection = carrier
	ctx = carrier.ctx
	stopParentClose := context.AfterFunc(parentCtx, func() { _ = carrier.Close() })
	defer func() {
		if !stopParentClose() {
			_ = carrier.Close()
		}
	}()

	deadline := time.Now().Add(s.carrierHandshakeTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
	// A carrier built around a link (cnc.Connection) ignores SetDeadline, so a
	// timer also closes it at the deadline.
	handshakeTimer := time.AfterFunc(time.Until(deadline), func() { _ = carrier.Close() })
	defer handshakeTimer.Stop()
	request, err := readCarrierRequest(connection)
	if err != nil {
		if !handshakeTimer.Stop() {
			return carrierHandshakeTimeout(err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	logicalHalfClose := false
	if request.Version == carrierVersionNegotiated {
		selected := request.Features & carrierFeaturesKnown
		status := carrierNegotiationAccepted
		if selected == 0 {
			status = carrierNegotiationNoFeatures
		}
		if err := writeCarrierNegotiationResponse(connection, status, selected, request.Nonce); err != nil {
			if !handshakeTimer.Stop() {
				return carrierHandshakeTimeout(err)
			}
			return err
		}
		if status != carrierNegotiationAccepted {
			return errors.New("no common SMUX carrier features")
		}
		logicalHalfClose = selected&carrierFeatureLogicalHalfClose != 0
	}
	if !handshakeTimer.Stop() {
		return carrierHandshakeTimeout(nil)
	}
	_ = connection.SetDeadline(time.Time{})
	// Version 1 option 0 explicitly keeps the carrier raw.
	if request.Padding != nil {
		connection = newPaddingConn(connection)
	}
	presence := session.PresenceScope{}
	if s.presenceProvider != nil {
		presence = s.presenceProvider.SnapshotPresence(ctx)
	}
	brutal := newServerBrutalController(ctx, s.setBrutalOptions)
	brutal.closeCarrier = carrier.Close
	if request.Protocol == protocolH2MUX {
		return s.serveH2Mux(ctx, connection, carrier, brutal, presence)
	}
	config := mplsmux.DefaultConfig()
	config.KeepAliveDisabled = true
	config.LogicalHalfClose = logicalHalfClose
	// A client sends a stream's open frame ahead of its request: a stream
	// takes a handshake slot only once its request starts to arrive, so a
	// burst of opens is not refused for the requests still behind it.
	config.AcceptOnFirstData = true
	config.MaxPendingOpens = defaultCarrierPendingOpens
	config.PendingOpenTimeout = s.streamHandshakeTimeout
	session, err := mplsmux.Server(connection, config)
	if err != nil {
		return err
	}

	defer func() { _ = session.Close() }()
	for {
		stream, acceptErr := session.AcceptStream()
		if acceptErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return acceptErr
		}
		select {
		case <-ctx.Done():
			_ = stream.Close()
			return ctx.Err()
		case <-session.CloseChan():
			_ = stream.Close()
			return net.ErrClosed
		default:
		}
		slot, admitted := s.admitStream(carrier)
		if !admitted {
			_ = stream.Abort()
			continue
		}
		if !carrier.beginHandler() {
			slot.release()
			_ = stream.Abort()
			continue
		}
		go func() {
			defer carrier.finishHandler()
			s.handleStream(ctx, stream, slot, brutal, presence)
		}()
	}
}

func (s *Service) handleStream(ctx context.Context, stream net.Conn, slot handshakeSlot, brutal *serverBrutalController, presence session.PresenceScope) {
	defer stream.Close()
	flags, destination, err := s.handshakeStream(ctx, stream)
	if err != nil {
		// Close may wait for the carrier, and once the slot is free nothing
		// bounds the handlers that do.
		abortStream(stream)
		slot.release()
		return
	}
	slot.release()
	if isBrutalDestination(destination) {
		if flags&streamFlagUDP != 0 || destination.Network != X.Network_TCP || destination.Port != 0 {
			_ = writeBrutalResponse(stream, 0, false, "invalid Brutal control destination")
			return
		}
		closeCarrier, _ := brutal.handle(ctx, stream, s.streamDeadline(ctx))
		if closeCarrier && brutal.closeCarrier != nil {
			_ = brutal.closeCarrier()
		}
		return
	}

	var reader buf.Reader = buf.NewReader(stream)
	var writer buf.Writer = buf.NewWriter(stream)
	if negotiated, ok := stream.(interface{ LogicalHalfCloseEnabled() bool }); ok && negotiated.LogicalHalfCloseEnabled() {
		writer = &negotiatedStreamWriter{Writer: writer, stream: stream.(interface{ CloseWrite() error })}
	}
	if flags&streamFlagUDP != 0 {
		unaddressed := flags&streamFlagPacketAddr == 0
		reader = &packetReader{stream: stream, unaddressed: unaddressed, destination: destination}
		writer = &packetWriter{stream: stream, unaddressed: unaddressed, destination: destination}
	}
	lease := presence.Prepare().Activate()
	defer lease.Close()
	streamCtx := session.ContextWithPresenceMode(streamContext(ctx), session.PresenceModeExternal)
	_ = s.dispatcher.DispatchLink(streamCtx, destination, &buf.Link{Reader: reader, Writer: writer})
}

// abortStream ends an SMUX stream without waiting for the carrier. An H2MUX
// stream has no Abort; its Close does not wait for the carrier.
func abortStream(stream net.Conn) {
	if aborter, ok := stream.(interface{ Abort() error }); ok {
		_ = aborter.Abort()
	}
}

// streamOpenDeadline bounds a stream's handshake from the arrival of its open
// frame: an SMUX stream reaches the handler with its first data, and the
// wait before that counts against the same timeout.
func (s *Service) streamOpenDeadline(ctx context.Context, stream net.Conn) time.Time {
	deadline := s.streamDeadline(ctx)
	if opened, ok := stream.(interface{ OpenedAt() time.Time }); ok {
		if at := opened.OpenedAt(); !at.IsZero() {
			if fromOpen := at.Add(s.streamHandshakeTimeout); fromOpen.Before(deadline) {
				return fromOpen
			}
		}
	}
	return deadline
}

func (s *Service) streamDeadline(ctx context.Context) time.Time {
	deadline := time.Now().Add(s.streamHandshakeTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		return contextDeadline
	}
	return deadline
}

// streamContext gives one carrier stream its own Outbound and Content.
//
// The carrier context is shared by every stream of the session, and the
// dispatcher, router and outbound handlers all write through those pointers
// (Outbound.Target, Content.SkipSniffingAttributes, ...). Dispatching every
// stream on the carrier context makes those writes alias, which races reads in
// the router matchers and the dialer, and can panic once a matcher observes an
// IP target replaced by a domain between the family check and the read.
//
// Equivalent to session.SubContextFromMuxInbound, except that helper panics on
// a carrier that already holds attributes. That is reachable here: an HTTP
// inbound sets sniffed attributes before dispatching to a client-supplied
// destination, which may be the SMUX one. Clone them per stream instead.
func streamContext(parent context.Context) context.Context {
	content := session.Content{}
	if carrier := session.ContentFromContext(parent); carrier != nil {
		content = *carrier
		content.Attributes = maps.Clone(carrier.Attributes)
	}
	return session.ContextWithContent(session.ContextWithOutbounds(parent, []*session.Outbound{{}}), &content)
}

func (s *Service) handshakeStream(ctx context.Context, stream net.Conn) (uint16, X.Destination, error) {
	_ = stream.SetDeadline(s.streamOpenDeadline(ctx, stream))
	defer stream.SetDeadline(time.Time{})
	flags, destination, err := readStreamRequest(stream)
	if err != nil {
		return 0, X.Destination{}, err
	}
	// A peer that closed the stream right after its request no longer reads
	// the status, so the write fails with io.EOF. The request and the data
	// sent before the close are buffered: dispatch them, as a connection
	// without mux delivers them. Replies then fail on the closed stream. A
	// carrier that ended fails the write with io.EOF too, and has nothing
	// left to dispatch for.
	if err := writeStreamResponse(stream, nil); err != nil && !(errors.Is(err, io.EOF) && closedByPeer(stream)) {
		return 0, X.Destination{}, err
	}
	return flags, destination, nil
}

func closedByPeer(stream net.Conn) bool {
	closed, ok := stream.(interface{ ClosedByPeer() bool })
	return ok && closed.ClosedByPeer()
}
