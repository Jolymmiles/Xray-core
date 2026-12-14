package multiplex

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

type ServerWorker struct {
	*carrier
	dispatch func(context.Context, net.Destination, *transport.Link) error
	// presence is the user of the connection; zero when untracked. The
	// worker counts it online for the XUDP flows bound to its sessions.
	presence session.PresenceScope
}

func NewServerWorker(ctx context.Context, dispatch func(context.Context, net.Destination, *transport.Link) error, link *transport.Link) *ServerWorker {
	return NewServerWorkerWithPresence(ctx, dispatch, link, session.PresenceScope{})
}

// NewServerWorkerWithPresence serves a connection of the user scope names.
// An XUDP flow counts that user online while one of the worker's sessions
// is bound to it; the dispatcher counts the plain sessions (docs/FORK.md).
func NewServerWorkerWithPresence(ctx context.Context, dispatch func(context.Context, net.Destination, *transport.Link) error, link *transport.Link, scope session.PresenceScope) *ServerWorker {
	w := &ServerWorker{carrier: newCarrier(ctx, *link, 60*time.Second, false), dispatch: dispatch, presence: scope}
	w.startKeepAlive(ctx)
	go w.run(ctx, w.handleStatusNew)
	return w
}

// A non-nil dispatch return rejects admission; accepted backend failures use the link.
func (w *ServerWorker) dispatchFlow(ctx context.Context, dest net.Destination, flow *inboundFlow, output buf.Writer) {
	if err := w.dispatch(ctx, dest, &transport.Link{Reader: flow, Writer: output}); err != nil {
		if flow.GlobalID != [8]byte{} {
			XUDPManager.Lock()
			if XUDPManager.Map[flow.key] == flow {
				delete(XUDPManager.Map, flow.key)
			}
			XUDPManager.Unlock()
		}
		w.cancel(err)
		flow.Interrupt()
		flow.finish(true)
		errors.LogInfoInner(ctx, err, "failed to dispatch request to ", dest)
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
