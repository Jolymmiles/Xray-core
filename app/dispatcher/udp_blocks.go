package dispatcher

import (
	"context"
	"net/netip"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// maxUDPDecisions bounds the destinations whose decision a UDP session keeps.
const maxUDPDecisions = 256

// udpTarget is a destination of a datagram by value: an inbound may keep the
// destination itself in the pooled buffer of the datagram.
type udpTarget struct {
	ip     netip.Addr
	domain string
	port   net.Port
}

func udpTargetOf(destination net.Destination) udpTarget {
	if ip, ok := net.AddressToNetIPAddr(destination.Address); ok {
		return udpTarget{ip: ip, port: destination.Port}
	}
	if destination.Address != nil && destination.Address.Family().IsDomain() {
		return udpTarget{domain: destination.Address.Domain(), port: destination.Port}
	}
	return udpTarget{port: destination.Port}
}

func (t udpTarget) sameHost(other udpTarget) bool {
	return t.ip == other.ip && t.domain == other.domain
}

func (t udpTarget) destination() net.Destination {
	if t.ip.IsValid() {
		return net.UDPDestination(net.IPAddress(t.ip.AsSlice()), t.port)
	}
	return net.UDPDestination(net.DomainAddress(t.domain), t.port)
}

// udpBlockReader reads the datagrams of a UDP session for its outbound. The
// route was picked for the first datagram, and the session keeps it and its
// socket wherever the others go. Those the rules block on their own are dropped
// here: a client could otherwise reach any blocked destination by a first
// datagram to an allowed one (docs/FORK.md).
type udpBlockReader struct {
	buf.Reader
	ctx   context.Context
	d     *DefaultDispatcher
	route udpRoute

	first udpTarget // the route of the session is that of this one
	// asked and sent are the hosts of the first datagram as the client named it
	// and as sniffing replaced it. The outbound sends what goes to the one to the
	// other, whatever the port (buf.EndpointOverrideReader).
	asked, sent udpTarget

	last   udpTarget // passes
	passes map[udpTarget]bool
}

// udpRoute asks for the route of one more destination of a session.
type udpRoute struct{ routing_session.Context }

// IsRunningSession keeps the router from telling a webhook of a new session.
func (*udpRoute) IsRunningSession() bool { return true }

// udpBlockTimeoutReader is a udpBlockReader of a buf.TimeoutReader.
type udpBlockTimeoutReader struct{ udpBlockReader }

// blockUDPTargets returns the reader of a UDP session that the router sent to
// an outbound for ob.
func (d *DefaultDispatcher) blockUDPTargets(ctx context.Context, reader buf.Reader, ob *session.Outbound, content *session.Content) buf.Reader {
	sniffed := *content
	first := udpTargetOf(ob.Target)
	r := udpBlockReader{
		Reader: reader,
		ctx:    ctx,
		d:      d,
		route:  udpRoute{routing_session.Context{Ctx: ctx, Inbound: session.InboundFromContext(ctx), Content: &sniffed}},
		first:  first,
		asked:  udpTargetOf(ob.OriginalTarget),
		sent:   first,
		last:   first,
		passes: make(map[udpTarget]bool),
	}
	if _, ok := reader.(buf.TimeoutReader); ok {
		return &udpBlockTimeoutReader{r}
	}
	return &r
}

func (r *udpBlockReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		mb, err := r.Reader.ReadMultiBuffer()
		if mb, dropped := r.drop(mb); !dropped || len(mb) > 0 || err != nil {
			return mb, err
		}
	}
}

func (r *udpBlockTimeoutReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	deadline := time.Now().Add(timeout)
	for {
		mb, err := r.Reader.(buf.TimeoutReader).ReadMultiBufferTimeout(timeout)
		if mb, dropped := r.drop(mb); !dropped || len(mb) > 0 || err != nil {
			return mb, err
		}
		if timeout = time.Until(deadline); timeout <= 0 {
			return nil, buf.ErrReadTimeout
		}
	}
}

// Interrupt implements common.Interruptible.
func (r *udpBlockReader) Interrupt() {
	common.Interrupt(r.Reader)
}

// drop releases the datagrams of mb that are blocked and reports whether there
// were any.
func (r *udpBlockReader) drop(mb buf.MultiBuffer) (buf.MultiBuffer, bool) {
	kept := 0
	for i, b := range mb {
		if b != nil && b.UDP != nil && !r.pass(udpTargetOf(*b.UDP)) {
			mb[i] = nil // before the release: mb may be a part of b
			b.Release()
			continue
		}
		if kept != i {
			mb[kept], mb[i] = b, nil
		}
		kept++
	}
	return mb[:kept], kept < len(mb)
}

func (r *udpBlockReader) pass(target udpTarget) bool {
	if target.sameHost(r.asked) {
		target.ip, target.domain = r.sent.ip, r.sent.domain
	}
	if target == r.last || target == r.first {
		return true
	}
	pass, known := r.passes[target]
	if !known {
		pass = !r.blocked(target.destination())
		if len(r.passes) >= maxUDPDecisions {
			for other := range r.passes {
				delete(r.passes, other)
				break
			}
		}
		r.passes[target] = pass
	}
	if pass {
		r.last = target
	}
	return pass
}

// blocked reports whether the rules send a session to destination to an
// outbound that drops everything, or to none that exists.
func (r *udpBlockReader) blocked(destination net.Destination) bool {
	r.route.Outbound = &session.Outbound{OriginalTarget: destination, Target: destination}
	tag, rule, err := r.d.pickRouteTag(&r.route)
	var handler outbound.Handler
	if err == nil {
		handler = r.d.ohm.GetHandler(tag)
	} else {
		if err != common.ErrNoClue {
			errors.LogErrorInner(r.ctx, err, "failed to pick route for ", destination)
		}
		handler = r.d.ohm.GetDefaultHandler()
	}
	if handler != nil && !blocksAll(handler) {
		return false
	}
	errors.LogInfo(r.ctx, "dropping the datagrams of this UDP session to ", destination, ": blocked by the route to [", tag, "], rule [", rule, "]")
	return true
}

// blocksAll reports whether handler takes traffic only to drop it.
func blocksAll(handler outbound.Handler) bool {
	h, ok := handler.(interface{ BlocksAll() bool })
	return ok && h.BlocksAll()
}

// pickRouteTag asks the router, which must not be nil, for an outbound.
func (d *DefaultDispatcher) pickRouteTag(ctx routing.Context) (outTag, ruleTag string, err error) {
	picker := d.routePicker
	if picker == nil {
		picker, _ = d.router.(routeTagPicker)
	}
	if picker != nil {
		return picker.PickRouteTag(ctx)
	}
	route, err := d.router.PickRoute(ctx)
	if err != nil {
		return "", "", err
	}
	return route.GetOutboundTag(), route.GetRuleTag(), nil
}
