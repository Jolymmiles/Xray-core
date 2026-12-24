package multiplex

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type ServerWorker struct {
	*carrier
	dispatch func(context.Context, net.Destination, *buf.Link) error
	// presence identifies the connection's user and is zero when untracked.
	presence session.PresenceScope
	track    TrackFunc
}

// TrackFunc registers a session that goes on after its connection with the
// connection's user. The context it returns also ends when the user is
// removed; it fails if the user is removed already. The session calls release
// once it is over.
type TrackFunc func(ctx context.Context) (tracked context.Context, release func(), err error)

func NewServerWorker(ctx context.Context, dispatch func(context.Context, net.Destination, *buf.Link) error, link *buf.Link) *ServerWorker {
	return NewServerWorkerWithPresence(ctx, dispatch, link, session.PresenceScope{}, nil)
}

// NewServerWorkerWithPresence serves a connection for the user named by scope.
// For a tracked user the worker holds one presence lease per plain session
// and one per XUDP flow while a session is bound to it (docs/FORK.md). track,
// unless nil, is called for each session that outlasts the connection.
func NewServerWorkerWithPresence(ctx context.Context, dispatch func(context.Context, net.Destination, *buf.Link) error, link *buf.Link, scope session.PresenceScope, track TrackFunc) *ServerWorker {
	ctx = withOwnAddresses(ctx)
	w := &ServerWorker{carrier: newCarrier(ctx, *link, 60*time.Second, false), dispatch: dispatch, presence: scope, track: track}
	w.startKeepAlive(ctx)
	go w.run(ctx, w.handleStatusNew)
	return w
}

// withOwnAddresses gives the sessions of a connection their own copy of its
// addresses: the inbound takes the ones it lent the connection back into a
// pool when the connection ends, and a session can go on after that.
func withOwnAddresses(ctx context.Context) context.Context {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil {
		return ctx
	}
	own := *inbound
	own.Source.Address = net.OwnedAddress(own.Source.Address)
	own.Local.Address = net.OwnedAddress(own.Local.Address)
	return session.ContextWithInbound(ctx, &own)
}

// A non-nil dispatch return rejects admission of this session only; accepted
// backend failures use the link. Upstream also cancels the connection, and
// with it every other session it carries (docs/FORK.md).
func (w *ServerWorker) dispatchFlow(ctx context.Context, dest net.Destination, flow *inboundFlow, output buf.Writer) {
	if flow.GlobalID != [8]byte{} {
		// The client can move an XUDP flow to another connection, so the end
		// of the one that opened it must not cut short the flow's sniffing,
		// a DNS lookup of its routing, or its admission to a reverse
		// (docs/FORK.md). The flow ends its reader and writer instead, which
		// ends the dispatch and with it this context.
		detached, cancel := context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		ctx = detached
	} else if !session.IsReverseMuxFromContext(w.carrier.ctx) {
		// The client may close the connection right behind the session's END.
		detached, cancel := context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		defer context.AfterFunc(w.carrier.ctx, func() {
			defer cancel()
			w.finishUpload(detached, flow)
		})()
		ctx = detached
	}
	if err := w.dispatch(ctx, dest, &buf.Link{Reader: flow, Writer: output}); err != nil {
		if flow.GlobalID != [8]byte{} {
			XUDPManager.Lock()
			if XUDPManager.Map[flow.key] == flow {
				delete(XUDPManager.Map, flow.key)
			}
			XUDPManager.Unlock()
		}
		flow.Interrupt()
		flow.finish(true)
		errors.LogInfoInner(ctx, err, "failed to dispatch request to ", dest)
	}
}

// finishUpload returns once a session whose connection has ended is to end as
// well. That is at once, unless its client had ended it: the whole upload has
// come then, and the target may take tailTimeout to read the rest of it, while
// the user is not removed (docs/FORK.md). ctx ends with the dispatch.
func (w *ServerWorker) finishUpload(ctx context.Context, flow *inboundFlow) {
	if !flow.settle() {
		return
	}
	if w.track != nil {
		tracked, release, err := w.track(ctx)
		if err != nil {
			return
		}
		defer release()
		ctx = tracked
	}
	timer := time.NewTimer(tailTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (w *ServerWorker) handleStatusNew(ctx context.Context, meta *FrameMetadata, reader *buf.BufferedReader) error {
	w.RLock()
	previous := w.sessions[meta.SessionID]
	w.RUnlock()
	if previous != nil {
		// A NEW for an ID in use neither dispatches nor replaces the
		// session that has it (docs/FORK.md); its payload is skipped.
		errors.LogInfo(ctx, "ignored a new session for ID ", meta.SessionID, ", which is in use")
		if meta.Option.Has(OptionData) {
			return copyFramePayload(reader, nil, meta.Target)
		}
		return nil
	}
	ctx = session.SubContextFromMuxInbound(ctx)
	if meta.Inbound != nil && meta.Inbound.Source.IsValid() && meta.Inbound.Local.IsValid() {
		if inbound := session.InboundFromContext(ctx); inbound != nil {
			newInbound := *inbound
			newInbound.Source = meta.Inbound.Source
			newInbound.Local = meta.Inbound.Local
			ctx = session.ContextWithInbound(ctx, &newInbound)
		}
	}
	errors.LogInfo(ctx, "received request for ", meta.Target)
	msg := &log.AccessMessage{
		To:     meta.Target,
		Status: log.AccessAccepted,
	}
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Source.IsValid() {
		msg.From = inbound.Source
		msg.Email = inbound.User.Email
	}
	ctx = log.ContextWithAccessMessage(ctx, msg)

	if network := session.AllowedNetworkFromContext(ctx); network != net.Network_Unknown && meta.Target.Network != network {
		return errors.New("unexpected network ", meta.Target.Network)
	}

	if meta.GlobalID != [8]byte{} {
		return w.bindXUDP(ctx, meta, reader)
	}

	tracked := w.presence.Subject().Email != ""
	if tracked {
		// The session counts its user online while it lasts. Left to the
		// dispatcher, the lease would last as long as the connection's
		// context, one for each session it ever carried (docs/FORK.md).
		ctx = session.ContextWithPresenceMode(ctx, session.PresenceModeExternal)
	}
	s := &Session{
		parent: w.carrier, phase: outputOpen,
		ID: meta.SessionID, target: net.Destination{Network: meta.Target.Network},
	}
	s.flow = newInboundFlow(ctx, [8]byte{})
	s.flow.binding = s
	s.flow.access.Lock()
	w.Lock()
	admitted := w.admitLocked(s)
	if admitted && tracked {
		// closeLocked closes it with the session.
		s.flow.lease = w.presence.Prepare().Activate()
	}
	w.Unlock()
	s.flow.access.Unlock()
	if !admitted {
		s.flow.Interrupt()
		return errors.New("failed to add new session")
	}
	var output buf.Writer = s
	if meta.Target.Network == net.Network_UDP {
		output = &flowOutput{s.flow}
	}
	go w.dispatchFlow(ctx, meta.Target, s.flow, output)
	if !meta.Option.Has(OptionData) {
		return nil
	}

	return copyFramePayload(reader, s, meta.Target)
}
