package udp

import (
	"context"
	goerrors "errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

type ResponseCallback func(ctx context.Context, packet *udp.Packet)

type connEntry struct {
	link   *transport.Link
	timer  *signal.ActivityTimer
	cancel context.CancelFunc
	closed atomic.Bool
}

func (c *connEntry) Close() error {
	c.timer.SetTimeout(0)
	return nil
}

func (c *connEntry) terminate() {
	if c.closed.Swap(true) {
		panic("terminate called more than once")
	}
	c.cancel()
	common.Interrupt(c.link.Reader)
	common.Interrupt(c.link.Writer)
}

type Dispatcher struct {
	sync.RWMutex
	conn       *connEntry
	dispatcher routing.Dispatcher
	callback   ResponseCallback
	callClose  func() error
	closed     bool
}

func NewDispatcher(dispatcher routing.Dispatcher, callback ResponseCallback) *Dispatcher {
	return &Dispatcher{
		dispatcher: dispatcher,
		callback:   callback,
	}
}

func (v *Dispatcher) RemoveRay() {
	v.Lock()
	defer v.Unlock()
	v.closed = true
	if v.conn != nil {
		v.conn.Close()
		v.conn = nil
	}
}

func (v *Dispatcher) getInboundRay(ctx context.Context, dest net.Destination) (*connEntry, error) {
	v.Lock()
	defer v.Unlock()

	if v.closed {
		return nil, errors.New("dispatcher is closed")
	}

	if v.conn != nil {
		if v.conn.closed.Load() {
			v.conn = nil
		} else {
			return v.conn, nil
		}
	}

	errors.LogInfo(ctx, "establishing new connection for ", dest)

	ctx, cancel := context.WithCancel(ctx)

	link, err := v.dispatcher.Dispatch(ctx, dest)
	if err != nil {
		cancel()
		return nil, errors.New("failed to dispatch request to ", dest).Base(err)
	}

	entry := &connEntry{
		link:   link,
		cancel: cancel,
	}

	entry.timer = signal.CancelAfterInactivity(ctx, entry.terminate, time.Minute)
	v.conn = entry
	go handleInput(ctx, entry, dest, v.callback, v.callClose)
	return entry, nil
}

func (v *Dispatcher) Dispatch(ctx context.Context, destination net.Destination, payload *buf.Buffer) {
	if err := v.dispatch(ctx, destination, payload); err != nil {
		errors.LogInfoInner(ctx, err, "failed to dispatch UDP payload")
	}
}

func (v *Dispatcher) dispatch(ctx context.Context, destination net.Destination, payload *buf.Buffer) error {
	destination = ownedDestination(destination)
	errors.LogDebug(ctx, "dispatch request to: ", destination)
	conn, err := v.getInboundRay(ctx, destination)
	if err != nil {
		payload.Release()
		return err
	}
	if conn.link.Writer == nil {
		payload.Release()
		return io.ErrClosedPipe
	}
	if err := conn.link.Writer.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
		conn.Close()
		return err
	}
	return nil
}

// sameUDPSource reports whether two destinations name the same source.
func sameUDPSource(a, b net.Destination) bool {
	return a.Network == b.Network && a.Port == b.Port && net.AddressEqual(a.Address, b.Address)
}

// ownedDestination returns a copy of destination that shares no memory with
// the packet buffer it may come from.
func ownedDestination(destination net.Destination) net.Destination {
	destination.Address = net.OwnedAddress(destination.Address)
	return destination
}

func handleInput(ctx context.Context, conn *connEntry, dest net.Destination, callback ResponseCallback, callClose func() error) {
	defer func() {
		conn.Close()
		if callClose != nil {
			callClose()
		}
	}()

	input := conn.link.Reader
	timer := conn.timer

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		mb, err := input.ReadMultiBuffer()
		if err != nil {
			if conn.closed.Load() {
				errors.LogDebugInner(ctx, err, "UDP input closed locally")
			} else if !goerrors.Is(err, io.EOF) {
				errors.LogInfoInner(ctx, err, "failed to handle UDP input")
			}
			return
		}
		timer.Update()
		for _, b := range mb {
			// dest outlives b: a later packet without an address takes it, and
			// a callback may keep Source. b.UDP can point into b's pooled
			// metadata, which the next packet reuses, so dest holds an owned
			// copy, made only when the source changes.
			if b.UDP != nil && !sameUDPSource(dest, *b.UDP) {
				dest = ownedDestination(*b.UDP)
			}
			callback(ctx, &udp.Packet{
				Payload: b,
				Source:  dest,
			})
		}
	}
}

type dispatcherConn struct {
	dispatcher *Dispatcher
	cache      chan *udp.Packet
	done       *done.Instance
	ctx        context.Context
}

func DialDispatcher(ctx context.Context, dispatcher routing.Dispatcher) (net.PacketConn, error) {
	c := &dispatcherConn{
		cache: make(chan *udp.Packet, 16),
		done:  done.New(),
		ctx:   ctx,
	}

	d := &Dispatcher{
		dispatcher: dispatcher,
		callback:   c.callback,
		callClose:  c.Close,
	}
	c.dispatcher = d
	return c, nil
}

func (c *dispatcherConn) callback(ctx context.Context, packet *udp.Packet) {
	select {
	case <-c.done.Wait():
		packet.Payload.Release()
		return
	case c.cache <- packet:
	default:
		packet.Payload.Release()
		return
	}
}

type domainUDPAddr struct {
	dest net.Destination
}

func (domainUDPAddr) Network() string  { return "udp" }
func (a domainUDPAddr) String() string { return a.dest.NetAddr() }

// ReadFrom reads a reply that p holds. It drops one longer than p and reads
// the next, where a copy of its start would pass for a whole reply.
func (c *dispatcherConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(p) == 0 {
		return 0, nil, nil
	}
	for {
		var packet *udp.Packet
		select {
		case <-c.done.Wait():
			select {
			case packet = <-c.cache:
			default:
				return 0, nil, io.EOF
			}
		case packet = <-c.cache:
		}
		if int(packet.Payload.Len()) > len(p) {
			packet.Payload.Release()
			continue
		}
		n := copy(p, packet.Payload.Bytes())
		var source net.Addr
		if packet.Source.Address != nil {
			if packet.Source.Address.Family().IsIP() {
				source = &net.UDPAddr{
					IP:   packet.Source.Address.IP(),
					Port: int(packet.Source.Port),
				}
			} else if packet.Source.Address.Family().IsDomain() {
				source = domainUDPAddr{dest: packet.Source}
			}
		}
		packet.Payload.Release()
		return n, source, nil
	}
}

// WriteTo dispatches p as one datagram, in a buffer of its size when a
// regular one does not hold it.
func (c *dispatcherConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var buffer *buf.Buffer
	if len(p) > buf.Size {
		buffer = buf.NewWithSize(int32(len(p)))
	} else {
		buffer = buf.New()
	}
	copy(buffer.Extend(int32(len(p))), p)

	var destination net.Destination
	if domainAddr, ok := addr.(domainUDPAddr); ok {
		destination = domainAddr.dest
	} else {
		destination = net.DestinationFromAddr(addr)
	}
	buffer.UDP = &destination
	if err := c.dispatcher.dispatch(c.ctx, destination, buffer); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *dispatcherConn) Close() error {
	return c.done.Close()
}

func (c *dispatcherConn) LocalAddr() net.Addr {
	return &net.UDPAddr{
		IP:   []byte{0, 0, 0, 0},
		Port: 0,
	}
}

func (c *dispatcherConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *dispatcherConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *dispatcherConn) SetWriteDeadline(t time.Time) error {
	return nil
}
