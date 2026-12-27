package inbound

import (
	"context"
	"net/netip"
	"sync"

	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/singmux"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type inboundWorker struct {
	gateway       net.Destination
	handler       *AlwaysOnInboundHandler
	listenFunc    internet.ListenFunc
	ports         []net.Port // all ports of the listener, if it has several
	cancel        context.CancelFunc
	closeListener func() error
}

// acceptsProxyProtocol reports whether the inbound reads a PROXY header, by
// sockopt acceptProxyProtocol or by a "proxy-protocol" TCP mask.
func acceptsProxyProtocol(s *internet.MemoryStreamConfig) bool {
	if s == nil {
		return false
	}
	if s.SocketSettings != nil && s.SocketSettings.AcceptProxyProtocol {
		return true
	}
	return s.FinalMask.AcceptsProxyProtocol()
}

func trustsXForwardedFor(stream *internet.MemoryStreamConfig) bool {
	return stream != nil && stream.SocketSettings != nil && len(stream.SocketSettings.TrustedXForwardedFor) > 0
}

// physicalPeerFromConn resolves the presence identity of a stream. When the
// inbound explicitly configures trustedXForwardedFor, the operator has declared
// the effective remote address trustworthy, so it wins over the accepted PROXY
// source; otherwise provenance is resolved as before.
func physicalPeerFromConn(conn net.Conn, stream *internet.MemoryStreamConfig) netip.Addr {
	if trustsXForwardedFor(stream) {
		if peer, ok := net.CanonicalPhysicalPeer(net.EffectiveAddress(conn.RemoteAddr())); ok {
			return peer
		}
	}

	if acceptsProxyProtocol(stream) {
		peer, _ := net.AcceptedProxyPeer(conn)
		return peer
	}

	peer, ok := net.PhysicalPeer(conn)
	if !ok {
		return netip.Addr{}
	}
	physicalPeer, _ := net.CanonicalPhysicalPeer(peer)
	return physicalPeer
}

func physicalPeerFromUDPDestination(source net.Destination) netip.Addr {
	if source.Network != net.Network_UDP || !source.IsValid() || !source.Address.Family().IsIP() {
		return netip.Addr{}
	}
	peer, _ := net.CanonicalPhysicalPeer(&net.UDPAddr{
		IP:   source.Address.IP(),
		Port: int(source.Port),
	})
	return peer
}

func (w *inboundWorker) Start() error {
	// Each worker owns one listener and shares its lifetime with that listener.
	workerCtx, cancel := context.WithCancel(w.handler.Ctx)
	ctx := workerCtx
	if provider, ok := w.handler.Proxy.(interface {
		ListenerContext(context.Context) context.Context
	}); ok {
		ctx = provider.ListenerContext(ctx)
	}

	if len(w.ports) > 1 {
		ctx = internet.ContextWithListenPorts(ctx, w.ports)
	}

	var listener internet.Listener
	var err error
	if w.gateway.Network == net.Network_UDP {
		listener, err = w.listenUDP(ctx)
	} else {
		listener, err = w.listenFunc(ctx, w.gateway.Address, w.gateway.Port, w.handler.StreamSettings, w.handleConnection)
		if err != nil {
			if w.gateway.Network == net.Network_UNIX {
				err = errors.New("failed to listen on unix address: ", w.gateway.Address).Base(err)
			} else {
				err = errors.New("failed to listen on address: ", w.gateway.Address, ":", w.gateway.Port).Base(err)
			}
		}
	}
	if err != nil {
		cancel()
		return err
	}
	w.cancel = cancel
	closeListener := sync.OnceValue(listener.Close)
	w.closeListener = closeListener
	context.AfterFunc(workerCtx, func() { _ = closeListener() })
	return nil
}

// handleConnection serves a connection a listener accepted, inline: every
// listener calls it from a goroutine of the connection's own, so the worker
// starts none (docs/FORK.md).
func (w *inboundWorker) handleConnection(ctx context.Context, conn stat.Connection) {
	if w.gateway.Network != net.Network_UNIX {
		ctx = internet.CaptureOriginalDestination(ctx, conn, w.handler.StreamSettings.SocketSettings)
	}
	w.handle(ctx, conn, netip.Addr{})
}

func (w *inboundWorker) Close() error {
	if w.closeListener == nil {
		return nil
	}
	// Canceling the worker closes the connections it serves, each in a
	// goroutine of its own, before the listener, whose Close may wait for
	// the handlers it started.
	w.cancel()
	return w.closeListener()
}

// handle serves conn under connCtx. A UDP session passes the peer its
// socket read reported; a stream reads it from conn.
func (w *inboundWorker) handle(connCtx context.Context, conn stat.Connection, udpPhysicalPeer netip.Addr) {
	// Register the close before anything reads conn: reading its PROXY
	// protocol header can block.
	ctx, cancel := context.WithCancel(connCtx)
	closeConn := conn.Close
	stop := context.AfterFunc(ctx, func() { _ = closeConn() })
	defer func() {
		stopped := stop()
		cancel()
		if stopped {
			_ = closeConn()
		}
	}()
	if ctx.Err() != nil {
		return
	}
	sid := session.NewID()

	target, _ := internet.OriginalDestinationFromContext(ctx)
	if w.gateway.Network == net.Network_TCP && target.IsValid() && w.isLoopback(target) {
		errors.LogError(c.ContextWithID(ctx, sid), "loopback connection detected")
		return
	}

	physicalPeer := udpPhysicalPeer
	if w.gateway.Network != net.Network_UDP {
		physicalPeer = physicalPeerFromConn(conn, w.handler.StreamSettings)
		if w.handler.UplinkCounter != nil || w.handler.DownlinkCounter != nil {
			conn = &stat.CounterConnection{
				Connection:   conn,
				ReadCounter:  w.handler.UplinkCounter,
				WriteCounter: w.handler.DownlinkCounter,
			}
		}
	}

	remoteAddr := conn.RemoteAddr()
	localAddr := conn.LocalAddr()
	var source, local net.Destination
	if addresses := net.AcquireTCPConnectionAddresses(remoteAddr, localAddr); addresses != nil {
		defer addresses.Release()
		source = addresses.Source()
		local = addresses.Local()
	} else {
		source = net.DestinationFromAddr(remoteAddr)
		local = net.DestinationFromAddr(localAddr)
	}
	inbound := session.Inbound{
		Source:       source,
		PhysicalPeer: physicalPeer,
		Local:        local,
		Gateway:      w.gateway,
		Tag:          w.handler.Tag,
	}
	if w.gateway.Network != net.Network_UDP {
		inbound.Conn = conn
	}
	ctx = session.ContextWithConnection(ctx, sid, inbound, session.Outbound{Target: target}, session.Content{SniffingRequest: w.handler.SniffingRequest})
	if w.gateway.Network == net.Network_TCP {
		if w.handler.brutal.Enabled {
			ctx = singmux.ContextWithServerBrutalOptions(ctx, w.handler.brutal)
		}
		if w.handler.h2mux.MaxReadFrameSize != 0 {
			ctx = singmux.ContextWithServerH2MuxOptions(ctx, w.handler.h2mux)
		}
	}
	if err := w.handler.Proxy.Process(ctx, w.gateway.Network, conn, w.handler.dispatcher); err != nil {
		errors.LogInfoInner(ctx, err, "connection ends")
	}
}

func (w *inboundWorker) isLoopback(target net.Destination) bool {
	if target.Port != w.gateway.Port {
		return false
	}
	address := w.gateway.Address
	if address == net.AnyIP || address == net.AnyIPv6 {
		return IsLocal(target.Address.IP())
	}
	if address.Family().IsDomain() && address.Domain() == "localhost" {
		address = net.LocalHostIP
	}
	return address == target.Address
}

func IsLocal(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.Equal(ip) {
			return true
		}
	}
	return false
}
