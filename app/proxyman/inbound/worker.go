package inbound

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/common/singmux"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/proxy"
	hysteria_proxy "github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/udp"
)

type worker interface {
	Start() error
	Close() error
	Port() net.Port
	Proxy() proxy.Inbound
}

type tcpWorker struct {
	address         net.Address
	port            net.Port
	proxy           proxy.Inbound
	stream          *internet.MemoryStreamConfig
	recvOrigDest    bool
	tag             string
	dispatcher      routing.Dispatcher
	sniffingRequest session.SniffingRequest
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter
	brutal          singmux.BrutalOptions
	h2mux           singmux.H2MuxOptions

	hub   internet.Listener
	conns liveConnections

	ctx    context.Context
	cancel context.CancelFunc
}

func getTProxyType(s *internet.MemoryStreamConfig) internet.SocketConfig_TProxyMode {
	if s == nil || s.SocketSettings == nil {
		return internet.SocketConfig_Off
	}
	return s.SocketSettings.Tproxy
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

func (w *tcpWorker) callback(conn stat.Connection) {
	ctx, cancel := context.WithCancel(w.ctx)
	// Track the connection before anything reads it: reading its PROXY
	// protocol header can block.
	live := w.conns.add(conn, cancel)
	if live == nil {
		cancel()
		conn.Close()
		return
	}
	defer w.conns.remove(live)
	sid := session.NewID()
	physicalPeer := physicalPeerFromConn(conn, w.stream)

	outbound := session.Outbound{}
	if w.recvOrigDest {
		var dest net.Destination
		switch getTProxyType(w.stream) {
		case internet.SocketConfig_Redirect:
			d, err := tcp.GetOriginalDestination(conn)
			if err != nil {
				errors.LogInfoInner(ctx, err, "failed to get original destination")
			} else {
				dest = d
			}
		case internet.SocketConfig_TProxy:
			dest = net.DestinationFromAddr(conn.LocalAddr())
		}

		if dest.IsValid() {
			// Check if try to connect to this inbound itself (can cause loopback)
			var isLoopBack bool
			if w.address == net.AnyIP || w.address == net.AnyIPv6 {
				if dest.Port.Value() == w.port.Value() && IsLocal(dest.Address.IP()) {
					isLoopBack = true
				}
			} else {
				if w.hub.Addr().String() == dest.NetAddr() {
					isLoopBack = true
				}
			}
			if isLoopBack {
				cancel()
				conn.Close()
				errors.LogError(ctx, errors.New("loopback connection detected"))
				return
			}
			outbound.Target = dest
		}
	}

	if w.uplinkCounter != nil || w.downlinkCounter != nil {
		conn = &stat.CounterConnection{
			Connection:   conn,
			ReadCounter:  w.uplinkCounter,
			WriteCounter: w.downlinkCounter,
		}
	}
	remoteAddr := conn.RemoteAddr()
	localAddr := conn.LocalAddr()
	connectionAddresses := net.AcquireTCPConnectionAddresses(remoteAddr, localAddr)
	var source, local net.Destination
	if connectionAddresses != nil {
		defer connectionAddresses.Release()
		source = connectionAddresses.Source()
		local = connectionAddresses.Local()
	} else {
		source = net.DestinationFromAddr(remoteAddr)
		local = net.DestinationFromAddr(localAddr)
	}
	inbound := session.Inbound{
		Source:       source,
		PhysicalPeer: physicalPeer,
		Local:        local,
		Gateway:      net.TCPDestination(w.address, w.port),
		Tag:          w.tag,
		Conn:         conn,
	}

	content := session.Content{}
	content.SniffingRequest = w.sniffingRequest
	ctx = session.ContextWithConnection(ctx, sid, inbound, outbound, content)
	if w.brutal.Enabled {
		ctx = singmux.ContextWithServerBrutalOptions(ctx, w.brutal)
	}
	if w.h2mux.MaxReadFrameSize != 0 {
		ctx = singmux.ContextWithServerH2MuxOptions(ctx, w.h2mux)
	}

	if err := w.proxy.Process(ctx, net.Network_TCP, conn, w.dispatcher); err != nil {
		errors.LogInfoInner(ctx, err, "connection ends")
	}
	cancel()
	conn.Close()
}

func (w *tcpWorker) handleConnection(conn stat.Connection) {
	w.callback(conn)
}

func (w *tcpWorker) Proxy() proxy.Inbound {
	return w.proxy
}

func (w *tcpWorker) Start() error {
	if w.ctx == nil {
		w.ctx = context.Background()
	}
	w.ctx, w.cancel = context.WithCancel(w.ctx)

	ctx := context.Background()

	if v, ok := w.proxy.(*hysteria_proxy.Server); ok {
		ctx = hysteria.ContextWithValidator(ctx, v.HysteriaInboundValidator())
	}

	hub, err := internet.ListenTCP(ctx, w.address, w.port, w.stream, w.handleConnection)
	if err != nil {
		return errors.New("failed to listen TCP on ", w.port).Base(err)
	}
	w.hub = hub
	return nil
}

func (w *tcpWorker) Close() error {
	if w.cancel != nil {
		w.cancel()
	}
	// End the connections before the hub: some hubs wait in Close for the
	// handlers serving their connections.
	w.conns.closeAll()
	var errs []interface{}
	if w.hub != nil {
		if err := common.Close(w.hub); err != nil {
			errs = append(errs, err)
		}
		if err := common.Close(w.proxy); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.New("failed to close all resources").Base(errors.New(serial.Concat(errs...)))
	}

	return nil
}

func (w *tcpWorker) Port() net.Port {
	return w.port
}

type udpConn struct {
	lastActivityTime int64 // in seconds
	reader           buf.Reader
	writer           buf.Writer
	output           func([]byte) (int, error)
	remote           net.Addr
	local            net.Addr
	done             *done.Instance
	uplink           stats.Counter
	downlink         stats.Counter
	inactive         bool
	cancel           context.CancelFunc
}

func (c *udpConn) setInactive() {
	c.inactive = true
}

func (c *udpConn) updateActivity() {
	atomic.StoreInt64(&c.lastActivityTime, time.Now().Unix())
}

// ReadMultiBuffer implements buf.Reader
func (c *udpConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := c.reader.ReadMultiBuffer()
	if err != nil {
		return nil, err
	}
	c.updateActivity()

	if c.uplink != nil {
		c.uplink.Add(int64(mb.Len()))
	}

	return mb, nil
}

func (c *udpConn) Read(buf []byte) (int, error) {
	panic("not implemented")
}

// Write implements io.Writer.
func (c *udpConn) Write(buf []byte) (int, error) {
	n, err := c.output(buf)
	if c.downlink != nil {
		c.downlink.Add(int64(n))
	}
	if err == nil {
		c.updateActivity()
	}
	return n, err
}

func (c *udpConn) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	common.Must(c.done.Close())
	common.Must(common.Close(c.writer))
	return nil
}

func (c *udpConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *udpConn) LocalAddr() net.Addr {
	return c.local
}

func (*udpConn) SetDeadline(time.Time) error {
	return nil
}

func (*udpConn) SetReadDeadline(time.Time) error {
	return nil
}

func (*udpConn) SetWriteDeadline(time.Time) error {
	return nil
}

type connID struct {
	src  net.Destination
	dest net.Destination
}

type udpWorker struct {
	sync.RWMutex

	proxy           proxy.Inbound
	hub             *udp.Hub
	address         net.Address
	port            net.Port
	tag             string
	stream          *internet.MemoryStreamConfig
	dispatcher      routing.Dispatcher
	sniffingRequest session.SniffingRequest
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter

	checker    *task.Periodic
	activeConn map[connID]*udpConn
	closed     bool // no new sessions once Close has run

	ctx    context.Context
	cancel context.CancelFunc
}

// getConnection returns the session of id, opening it if needed together
// with the context to serve it with. It returns nil once Close has run.
func (w *udpWorker) getConnection(id connID) (*udpConn, context.Context, bool) {
	w.Lock()
	defer w.Unlock()

	if w.closed {
		return nil, nil, false
	}
	if conn, found := w.activeConn[id]; found && !conn.done.Done() {
		conn.updateActivity()
		return conn, nil, true
	}

	pReader, pWriter := pipe.New(pipe.DiscardOverflow(), pipe.WithSizeLimit(16*1024))
	conn := &udpConn{
		reader: pReader,
		writer: pWriter,
		output: func(b []byte) (int, error) {
			return w.hub.WriteTo(b, id.src)
		},
		remote: &net.UDPAddr{
			IP:   id.src.Address.IP(),
			Port: int(id.src.Port),
		},
		local: &net.UDPAddr{
			IP:   w.address.IP(),
			Port: int(w.port),
		},
		done:     done.New(),
		uplink:   w.uplinkCounter,
		downlink: w.downlinkCounter,
	}
	// Set the session's cancel before publishing it: the cleaner and Close
	// cancel what they find in activeConn.
	ctx, cancel := context.WithCancel(w.ctx)
	conn.cancel = cancel
	w.activeConn[id] = conn

	conn.updateActivity()
	return conn, ctx, false
}

func (w *udpWorker) callback(b *buf.Buffer, source, originalDest, physicalPeer net.Destination) {
	id := connID{
		src: source,
	}
	if originalDest.IsValid() {
		b.UDP = &originalDest
	}
	conn, ctx, existing := w.getConnection(id)
	if conn == nil {
		b.Release()
		return
	}

	// payload will be discarded in pipe is full.
	conn.writer.WriteMultiBuffer(buf.MultiBuffer{b})

	if !existing {
		// Close may take the session away before the cleaner starts; the
		// cleaner then finds no session and stops at once.
		if err := w.checker.Start(); err != nil && !w.isClosed() {
			common.Must(err)
		}

		go func() {
			sid := session.NewID()
			ctx = c.ContextWithID(ctx, sid)

			outbounds := []*session.Outbound{{}}
			if originalDest.IsValid() {
				outbounds[0].Target = originalDest
			}
			ctx = session.ContextWithOutbounds(ctx, outbounds)
			local := net.DestinationFromAddr(w.hub.Addr())
			if local.Address == net.AnyIP || local.Address == net.AnyIPv6 {
				if source.Address.Family().IsIPv4() {
					local.Address = net.AnyIP
				} else if source.Address.Family().IsIPv6() {
					local.Address = net.AnyIPv6
				}
			}

			ctx = session.ContextWithInbound(ctx, &session.Inbound{
				Source:       source,
				PhysicalPeer: physicalPeerFromUDPDestination(physicalPeer),
				Local:        local, // Due to some limitations, in UDP connections, localIP is always equal to listen interface IP
				Gateway:      net.UDPDestination(w.address, w.port),
				Tag:          w.tag,
			})
			content := new(session.Content)
			content.SniffingRequest = w.sniffingRequest
			ctx = session.ContextWithContent(ctx, content)
			if err := w.proxy.Process(ctx, net.Network_UDP, conn, w.dispatcher); err != nil {
				errors.LogInfoInner(ctx, err, "connection ends")
			}
			conn.Close()
			w.removeConn(id, conn)
		}()
	}
}

// removeConn forgets conn, an ended session of id, unless the cleaner or
// Close already did. A newer session of the same source, which a datagram
// may have opened once conn was done, stays.
func (w *udpWorker) removeConn(id connID, conn *udpConn) {
	w.Lock()
	defer w.Unlock()
	if conn.inactive {
		return
	}
	conn.setInactive()
	if w.activeConn[id] == conn {
		delete(w.activeConn, id)
	}
}

func (w *udpWorker) isClosed() bool {
	w.RLock()
	defer w.RUnlock()
	return w.closed
}

func (w *udpWorker) handlePackets() {
	receive := w.hub.Receive()
	for payload := range receive {
		w.callback(payload.Payload, payload.Source, payload.Target, payload.PhysicalPeer)
	}
}

func (w *udpWorker) clean() error {
	nowSec := time.Now().Unix()
	w.Lock()
	defer w.Unlock()

	if len(w.activeConn) == 0 {
		return errors.New("no more connections. stopping...")
	}

	for addr, conn := range w.activeConn {
		if nowSec-atomic.LoadInt64(&conn.lastActivityTime) > 2*60 {
			if !conn.inactive {
				conn.setInactive()
				delete(w.activeConn, addr)
			}
			conn.Close()
		}
	}

	if len(w.activeConn) == 0 {
		w.activeConn = make(map[connID]*udpConn, 16)
	}

	return nil
}

func (w *udpWorker) Start() error {
	if w.ctx == nil {
		w.ctx = context.Background()
	}
	w.ctx, w.cancel = context.WithCancel(w.ctx)

	w.activeConn = make(map[connID]*udpConn, 16)
	ctx := context.Background()
	h, err := udp.ListenUDP(ctx, w.address, w.port, w.stream, udp.HubCapacity(256))
	if err != nil {
		return err
	}

	w.checker = &task.Periodic{
		Interval: time.Minute,
		Execute:  w.clean,
	}

	w.hub = h
	go w.handlePackets()
	return nil
}

func (w *udpWorker) Close() error {
	w.Lock()
	// Open no more sessions; a datagram already in callback then opens none.
	w.closed = true

	if w.cancel != nil {
		w.cancel()
	}

	var errs []interface{}

	if w.hub != nil {
		if err := w.hub.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	w.Unlock()

	if w.checker != nil {
		if err := w.checker.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	// Take the sessions once the cleaner has stopped, and close them:
	// closing a session cancels its context and ends its reads, so its
	// Process returns.
	w.Lock()
	sessions := w.activeConn
	w.activeConn = make(map[connID]*udpConn)
	for _, conn := range sessions {
		conn.setInactive()
	}
	w.Unlock()
	for _, conn := range sessions {
		conn.Close()
	}

	if err := common.Close(w.proxy); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return errors.New("failed to close all resources").Base(errors.New(serial.Concat(errs...)))
	}
	return nil
}

func (w *udpWorker) Port() net.Port {
	return w.port
}

func (w *udpWorker) Proxy() proxy.Inbound {
	return w.proxy
}

type dsWorker struct {
	address         net.Address
	proxy           proxy.Inbound
	stream          *internet.MemoryStreamConfig
	tag             string
	dispatcher      routing.Dispatcher
	sniffingRequest session.SniffingRequest
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter

	hub   internet.Listener
	conns liveConnections

	ctx    context.Context
	cancel context.CancelFunc
}

func (w *dsWorker) callback(conn stat.Connection) {
	ctx, cancel := context.WithCancel(w.ctx)
	// Track the connection before anything reads it: reading its PROXY
	// protocol header can block.
	live := w.conns.add(conn, cancel)
	if live == nil {
		cancel()
		conn.Close()
		return
	}
	defer w.conns.remove(live)
	sid := session.NewID()
	ctx = c.ContextWithID(ctx, sid)
	physicalPeer := physicalPeerFromConn(conn, w.stream)

	if w.uplinkCounter != nil || w.downlinkCounter != nil {
		conn = &stat.CounterConnection{
			Connection:   conn,
			ReadCounter:  w.uplinkCounter,
			WriteCounter: w.downlinkCounter,
		}
	}
	ctx = session.ContextWithInbound(ctx, &session.Inbound{
		Source:       net.DestinationFromAddr(conn.RemoteAddr()),
		PhysicalPeer: physicalPeer,
		Local:        net.DestinationFromAddr(conn.LocalAddr()),
		Gateway:      net.UnixDestination(w.address),
		Tag:          w.tag,
		Conn:         conn,
	})

	content := new(session.Content)
	content.SniffingRequest = w.sniffingRequest
	ctx = session.ContextWithContent(ctx, content)

	if err := w.proxy.Process(ctx, net.Network_UNIX, conn, w.dispatcher); err != nil {
		errors.LogInfoInner(ctx, err, "connection ends")
	}
	cancel()
	if err := conn.Close(); err != nil {
		errors.LogInfoInner(ctx, err, "failed to close connection")
	}
}

func (w *dsWorker) Proxy() proxy.Inbound {
	return w.proxy
}

func (w *dsWorker) Port() net.Port {
	return net.Port(0)
}

func (w *dsWorker) Start() error {
	if w.ctx == nil {
		w.ctx = context.Background()
	}
	w.ctx, w.cancel = context.WithCancel(w.ctx)

	ctx := context.Background()
	hub, err := internet.ListenUnix(ctx, w.address, w.stream, func(conn stat.Connection) {
		go w.callback(conn)
	})
	if err != nil {
		return errors.New("failed to listen Unix Domain Socket on ", w.address).Base(err)
	}
	w.hub = hub
	return nil
}

func (w *dsWorker) Close() error {
	if w.cancel != nil {
		w.cancel()
	}
	// End the connections before the hub: some hubs wait in Close for the
	// handlers serving their connections.
	w.conns.closeAll()
	var errs []interface{}
	if w.hub != nil {
		if err := common.Close(w.hub); err != nil {
			errs = append(errs, err)
		}
		if err := common.Close(w.proxy); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.New("failed to close all resources").Base(errors.New(serial.Concat(errs...)))
	}

	return nil
}

func IsLocal(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ipnet.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}
