package internet

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"syscall"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
)

const (
	UDPSize = 4096
)

type MaskDialer struct {
	OwnerCtx context.Context
	Source   net.Addr
	DialTCP  func(context.Context, net.Destination) (net.Conn, error)
	DialUDP  func(context.Context, net.Destination) (net.PacketConn, net.Addr, error)
}

func (d *MaskDialer) Owner() context.Context {
	if d == nil {
		return nil
	}
	return d.OwnerCtx
}

type TCPMask interface {
	WrapConnClient(context.Context, net.Conn, *net.Destination, *MaskDialer) (net.Conn, error)
	WrapConnServer(context.Context, net.Conn) (net.Conn, error)
}

type UDPMask interface {
	WrapPacketConnClient(context.Context, net.PacketConn, *net.Destination, *MaskDialer) (net.PacketConn, error)
	WrapPacketConnServer(context.Context, net.PacketConn) (net.PacketConn, error)
}

type TcpMaskConn interface {
	RawConn() net.Conn
	Splice() bool
}

func UnwrapTcpMask(conn net.Conn) net.Conn {
	for {
		if v, ok := conn.(TcpMaskConn); ok {
			if !v.Splice() {
				return conn
			}
			conn = v.RawConn()
		} else {
			return conn
		}
	}
}

func newZeroUDPAddr() *net.UDPAddr {
	return &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
}

// PacketConnFromConn unwraps a UDP net.Conn returned by DialUDP or DialSystem into a PacketConn and remote address.
func PacketConnFromConn(conn net.Conn) (net.PacketConn, net.Addr) {
	switch c := conn.(type) {
	case *net.PacketConnWrapper:
		return c.PacketConn, c.RemoteAddr()
	case *cnc.Connection:
		return &FakePacketConn{Conn: c}, newZeroUDPAddr()
	case *net.UDPConn:
		if addr, ok := c.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
			return &FakePacketConn{Conn: c}, addr
		}
		return c, newZeroUDPAddr()
	default:
		if addr, ok := conn.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
			return &FakePacketConn{Conn: conn}, addr
		}
		return &FakePacketConn{Conn: conn}, newZeroUDPAddr()
	}
}

// FinalMask wraps system dial and listen operations with optional TCP/UDP mask chains.
// A zero-value FinalMask dials and listens directly via system dialer/listener.
type FinalMask struct {
	SocketSettings *SocketConfig
	OwnerCtx       context.Context

	tcpMasks  []TCPMask
	udpMasks  []UDPMask
	rawUDPErr error

	// baseDialUDP and baseListenUDP open the socket below the UDP masks in
	// the tests of this package; nil opens a system socket.
	baseDialUDP   func(context.Context, net.Destination) (net.PacketConn, net.Addr, error)
	baseListenUDP func(context.Context, net.Addr) (net.PacketConn, error)
}

func NewFinalMask(tcpMasks []TCPMask, udpMasks []UDPMask, sockopt *SocketConfig) FinalMask {
	var rawUDPErr error
	if spliceUnchecked(udpMasks) {
		rawUDPErr = errRawUDPSplice
	}
	tcpCopy := slices.Clone(tcpMasks)
	udpCopy := slices.Clone(udpMasks)
	slices.Reverse(tcpCopy)
	slices.Reverse(udpCopy)
	return FinalMask{
		SocketSettings: sockopt,
		tcpMasks:       tcpCopy,
		udpMasks:       udpCopy,
		rawUDPErr:      rawUDPErr,
	}
}

func (fm FinalMask) HasMasks() bool {
	return len(fm.tcpMasks) > 0 || len(fm.udpMasks) > 0
}

func (fm FinalMask) dialBaseUDPPacket(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
	if fm.baseDialUDP != nil {
		return fm.baseDialUDP(ctx, dest)
	}
	conn, err := DialSystem(ctx, dest, fm.SocketSettings)
	if err != nil {
		return nil, nil, err
	}
	pktConn, addr := PacketConnFromConn(conn)
	return pktConn, addr, nil
}

func (fm FinalMask) maskDialer() *MaskDialer {
	return &MaskDialer{
		OwnerCtx: fm.OwnerCtx,
		DialTCP: func(ctx context.Context, dest net.Destination) (net.Conn, error) {
			return DialSystem(ctx, dest, fm.SocketSettings)
		},
		DialUDP: fm.dialBaseUDPPacket,
	}
}

func (fm FinalMask) DialTCP(ctx context.Context, dest net.Destination) (net.Conn, error) {
	conn, err := DialSystem(ctx, dest, fm.SocketSettings)
	if err != nil || len(fm.tcpMasks) == 0 {
		return conn, err
	}
	dialer := fm.maskDialer()
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Source.IsValid() {
		dialer.Source = inbound.Source.RawNetAddr()
	}
	for _, mask := range fm.tcpMasks {
		wrapped, err := mask.WrapConnClient(ctx, conn, &dest, dialer)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = wrapped
	}
	return conn, nil
}

// ListenTCP listens like ListenSystemTCP, freezing the physical peer of each
// accepted connection before any mask or transport wraps it.
func (fm FinalMask) ListenTCP(ctx context.Context, addr net.Addr) (net.Listener, error) {
	listener, err := ListenSystemCapturingPhysicalPeer(ctx, addr, fm.SocketSettings)
	if err != nil {
		return nil, err
	}
	return fm.WrapTCPListener(ctx, listener)
}

// WrapTCPListener applies the configured TCP masks to an already-opened net.Listener.
func (fm FinalMask) WrapTCPListener(ctx context.Context, listener net.Listener) (net.Listener, error) {
	if len(fm.tcpMasks) == 0 {
		return listener, nil
	}
	off := 0
	proxied := fm.SocketSettings != nil && fm.SocketSettings.AcceptProxyProtocol
	for i, mask := range fm.tcpMasks {
		proxied = proxied || acceptsProxyProtocol(mask)
		wrapper, ok := mask.(interface {
			Listen(net.Listener) (net.Listener, error)
		})
		if !ok {
			continue
		}
		listen := wrapper.Listen
		if wrapper, ok := mask.(interface {
			ListenProxied(net.Listener) (net.Listener, error)
		}); ok && proxied {
			listen = wrapper.ListenProxied
		}
		base := listener
		if i > off {
			base = &finalMaskTCPListener{Listener: listener, ctx: ctx, tcpMasks: fm.tcpMasks[off:i]}
		}
		wrapped, err := listen(base)
		if err != nil {
			_ = listener.Close()
			return nil, err
		}
		listener = wrapped
		off = i + 1
	}
	if off < len(fm.tcpMasks) {
		return &finalMaskTCPListener{Listener: listener, ctx: ctx, tcpMasks: fm.tcpMasks[off:]}, nil
	}
	return listener, nil
}

// CheckRawUDP refuses a SpliceMask without an IntegrityMask outside it on a
// path that carries UDP without QUIC above the masks. The UDP outbounds, the
// UDP inbounds and WireGuard use the stream's masks whatever its network is,
// so the QUIC exemption of CheckDatagramIntegrity does not hold for them.
func (fm FinalMask) CheckRawUDP() error {
	return fm.rawUDPErr
}

// AcceptsProxyProtocol reports whether a TCP mask of fm reads a PROXY header
// on the connections it accepts.
func (fm FinalMask) AcceptsProxyProtocol() bool {
	return slices.ContainsFunc(fm.tcpMasks, acceptsProxyProtocol)
}

func acceptsProxyProtocol(mask TCPMask) bool {
	m, ok := mask.(interface{ AcceptsProxyProtocol() bool })
	return ok && m.AcceptsProxyProtocol()
}

// DialUDP dials UDP below the masks for a transport that checks each datagram
// above them, such as QUIC.
func (fm FinalMask) DialUDP(ctx context.Context, dest net.Destination) (net.Conn, error) {
	return fm.dialUDPBelowMasks(ctx, dest, false)
}

// DialRawUDP is DialUDP for a path that hands each datagram on as it is, with
// no transport above the masks to reject a damaged one: freedom and the UDP of
// other outbounds. It refuses the masks CheckRawUDP refuses, and its masks read
// a socket that drops a datagram longer than the read (wholeDatagramConn).
func (fm FinalMask) DialRawUDP(ctx context.Context, dest net.Destination) (net.Conn, error) {
	if err := fm.CheckRawUDP(); err != nil {
		return nil, err
	}
	return fm.dialUDPBelowMasks(ctx, dest, true)
}

func (fm FinalMask) dialUDPBelowMasks(ctx context.Context, dest net.Destination, whole bool) (net.Conn, error) {
	if len(fm.udpMasks) == 0 {
		return DialSystem(ctx, dest, fm.SocketSettings)
	}
	for i := 1; i < len(fm.udpMasks); i++ {
		if _, ok := fm.udpMasks[i].(interface{ HandleDial() }); ok {
			return nil, fmt.Errorf("incorrect index: %d %T", i, fm.udpMasks[i])
		}
	}

	var conn net.PacketConn
	var addr net.Addr
	var err error
	if _, ok := fm.udpMasks[0].(interface{ HandleDial() }); !ok {
		conn, addr, err = fm.dialBaseUDPPacket(ctx, dest)
		if err != nil {
			return nil, err
		}
		if whole {
			conn = DropCutDatagrams(conn)
		}
	}
	// A raw path checks every header group; a QUIC path, none.
	wholeAbove := len(fm.udpMasks)
	if whole {
		wholeAbove = -1
	}
	dialer := fm.maskDialer()
	conn, err = wrapUDPMasks(ctx, conn, fm.udpMasks, wholeAbove, func(mask UDPMask, c net.PacketConn) (net.PacketConn, error) {
		if c == nil && isUDPHeaderMask(mask) {
			return mask.WrapPacketConnClient(ctx, nil, nil, nil)
		}
		return mask.WrapPacketConnClient(ctx, c, &dest, dialer)
	})
	if err != nil {
		return nil, err
	}
	if addr == nil {
		addr = newZeroUDPAddr()
	}
	return &net.PacketConnWrapper{PacketConn: conn, Dest: addr}, nil
}

// ListenUDP listens for UDP below the masks for a transport that checks each
// datagram above them, such as QUIC.
func (fm FinalMask) ListenUDP(ctx context.Context, addr net.Addr) (net.PacketConn, error) {
	return fm.listenUDPBelowMasks(ctx, addr, false)
}

// ListenRawPacket is ListenUDP for a path that hands each datagram on as it
// is, as DialRawUDP is DialUDP for one: the UDP inbounds and mKCP. It refuses
// the masks CheckRawUDP refuses.
func (fm FinalMask) ListenRawPacket(ctx context.Context, addr net.Addr) (net.PacketConn, error) {
	if err := fm.CheckRawUDP(); err != nil {
		return nil, err
	}
	return fm.listenUDPBelowMasks(ctx, addr, true)
}

type udpSocket interface {
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type udpSocketConn struct {
	net.PacketConn
	udpSocket
}

// ListenUDPForQUIC is ListenUDP for a QUIC server. Behind a single mask that
// allows it (KeepsUDPSocket), QUIC reaches the UDP socket, enlarges its buffers
// and forbids fragmentation; reached is then true, and the server must start
// with packets of 1200 bytes, which with the 8 bytes of salamander or gecko fit
// a path of 1236 bytes over IPv4 and 1256 over IPv6. Gecko also pads handshake
// packets up to its packetSize, so one above 1208 needs up to 24 bytes more.
func (fm FinalMask) ListenUDPForQUIC(ctx context.Context, addr net.Addr) (conn net.PacketConn, reached bool, err error) {
	if len(fm.udpMasks) != 1 {
		conn, err = fm.ListenUDP(ctx, addr)
		return conn, false, err
	}
	if mask, ok := fm.udpMasks[0].(interface{ KeepsUDPSocket() bool }); !ok || !mask.KeepsUDPSocket() {
		conn, err = fm.ListenUDP(ctx, addr)
		return conn, false, err
	}
	raw, err := fm.listenBaseUDP(ctx, addr)
	if err != nil {
		return nil, false, err
	}
	conn, err = fm.WrapUDPPacketConn(ctx, raw)
	if err != nil {
		return nil, false, err
	}
	socket, ok := raw.(udpSocket)
	if !ok {
		return conn, false, nil
	}
	return &udpSocketConn{conn, socket}, true, nil
}

func (fm FinalMask) listenUDPBelowMasks(ctx context.Context, addr net.Addr, whole bool) (net.PacketConn, error) {
	if len(fm.udpMasks) == 0 {
		return ListenSystemUDP(ctx, addr, fm.SocketSettings)
	}
	// A mask that preserves server packet reads (xdns) owns the read size of
	// the socket below it, including its native truncation.
	lastPreserve := -1
	for i, mask := range fm.udpMasks {
		if _, ok := mask.(interface{ PreserveServerPacketReads() }); ok {
			lastPreserve = i
		}
		if i == 0 {
			continue
		}
		if _, ok := mask.(interface{ HandleListen() }); ok {
			return nil, fmt.Errorf("incorrect index: %d %T", i, mask)
		}
	}

	var conn net.PacketConn
	var err error
	if _, ok := fm.udpMasks[0].(interface{ HandleListen() }); !ok {
		conn, err = fm.listenBaseUDP(ctx, addr)
		if err != nil {
			return nil, err
		}
		if whole && lastPreserve < 0 {
			conn = DropCutDatagrams(conn)
		}
	}
	wholeAbove := len(fm.udpMasks)
	if whole {
		wholeAbove = lastPreserve
	}
	conn, err = wrapUDPMasks(ctx, conn, fm.udpMasks, wholeAbove, func(mask UDPMask, c net.PacketConn) (net.PacketConn, error) {
		return mask.WrapPacketConnServer(ctx, c)
	})
	if err != nil {
		return nil, err
	}
	// The inbound reads control messages itself when all masks pass through.
	if raw, ok := conn.(*wholeDatagramConn); ok {
		return raw.PacketConn, nil
	}
	return conn, nil
}

func (fm FinalMask) listenBaseUDP(ctx context.Context, addr net.Addr) (net.PacketConn, error) {
	if fm.baseListenUDP != nil {
		return fm.baseListenUDP(ctx, addr)
	}
	return ListenSystemUDP(ctx, addr, fm.SocketSettings)
}

// WrapUDPPacketConn applies the configured UDP masks to an already-opened net.PacketConn.
func (fm FinalMask) WrapUDPPacketConn(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	if len(fm.udpMasks) == 0 {
		return conn, nil
	}
	return wrapUDPMasks(ctx, conn, fm.udpMasks, len(fm.udpMasks), func(mask UDPMask, c net.PacketConn) (net.PacketConn, error) {
		return mask.WrapPacketConnServer(ctx, c)
	})
}

func isUDPHeaderMask(mask UDPMask) bool {
	_, ok := mask.(interface{ HeaderConn() })
	return ok
}

// wrapUDPMasks wraps conn in masks, innermost first. A group of header masks
// whose last index is above wholeAbove drops a datagram that does not fit the
// read it serves.
func wrapUDPMasks(
	ctx context.Context,
	conn net.PacketConn,
	masks []UDPMask,
	wholeAbove int,
	wrap func(UDPMask, net.PacketConn) (net.PacketConn, error),
) (net.PacketConn, error) {
	var sizes []int
	var conns []net.PacketConn
	flushHeaders := func(lastIndex int) {
		if len(conns) > 0 {
			conn = newHeaderManagerConn(ctx, conn, sizes, conns, lastIndex > wholeAbove)
			sizes = nil
			conns = nil
		}
	}

	for i, mask := range masks {
		if isUDPHeaderMask(mask) {
			hc, err := wrap(mask, nil)
			if err != nil {
				common.CloseIfExists(conn)
				return nil, err
			}
			sizes = append(sizes, hc.(interface{ Size() int }).Size())
			conns = append(conns, hc)
			continue
		}
		flushHeaders(i - 1)
		next, err := wrap(mask, conn)
		if err != nil {
			common.CloseIfExists(conn)
			return nil, err
		}
		conn = next
	}
	flushHeaders(len(masks) - 1)
	return conn, nil
}

type headerManagerConn struct {
	net.PacketConn
	ctx        context.Context
	headerSize int
	sizes      []int
	conns      []net.PacketConn
	// whole drops a datagram longer than the read rather than cut it.
	whole bool
}

func newHeaderManagerConn(ctx context.Context, conn net.PacketConn, sizes []int, conns []net.PacketConn, whole bool) *headerManagerConn {
	sum := 0
	for _, s := range sizes {
		sum += s
	}
	return &headerManagerConn{
		PacketConn: conn,
		ctx:        ctx,
		headerSize: sum,
		sizes:      sizes,
		conns:      conns,
		whole:      whole,
	}
}

func (c *headerManagerConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	b := p
	if len(b) < UDPSize {
		buf := buf.New()
		buf.Resize(0, UDPSize)
		b = buf.Bytes()
		defer buf.Release()
	}

	for {
		n, addr, err = c.PacketConn.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		if n < c.headerSize {
			errors.LogError(c.ctx, "[mask] drop packet from ", addr, " with size ", n)
			continue
		}

		payload := b[:n]
		for i, hc := range c.conns {
			n, _, err = hc.ReadFrom(payload)
			if err != nil {
				errors.LogErrorInner(c.ctx, err, "[mask] drop packet from ", addr, " with size ", n)
				break
			}
			payload = payload[c.sizes[i] : n+c.sizes[i]]
		}
		if err != nil {
			continue
		}
		if c.whole && len(payload) > len(p) {
			continue
		}
		return copy(p, payload), addr, nil
	}
}

func (c *headerManagerConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	sum := c.headerSize
	if sum+len(p) > UDPSize {
		errors.LogError(c.ctx, "[mask] drop packet to ", addr, " with size ", len(p))
		return 0, nil
	}

	buf := buf.New()
	buf.Resize(0, UDPSize)
	b := buf.Bytes()
	defer buf.Release()

	n = copy(b[sum:], p)
	for i := len(c.conns) - 1; i >= 0; i-- {
		n, err = c.conns[i].WriteTo(b[sum-c.sizes[i]:n+sum], nil)
		if err != nil {
			errors.LogErrorInner(c.ctx, err, "[mask] drop packet to ", addr, " with size ", len(p))
			return 0, nil
		}
		sum -= c.sizes[i]
	}

	if n > UDPSize {
		errors.LogError(c.ctx, "[mask] drop packet to ", addr, " with size ", len(p))
		return 0, nil
	}
	if _, err = c.PacketConn.WriteTo(b[:n], addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

type finalMaskTCPListener struct {
	net.Listener
	ctx      context.Context
	tcpMasks []TCPMask
}

func (l *finalMaskTCPListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return conn, err
	}
	source := conn
	var accepted net.Conn
	for _, mask := range l.tcpMasks {
		if before := cmp.Or(accepted, source); acceptsProxyProtocol(mask) && conn != before {
			// A header without a source stands for the one read before it, which
			// a mask in between hides.
			conn = net.PreservePhysicalPeer(before, conn)
		}
		newConn, err := mask.WrapConnServer(l.ctx, conn)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if acceptsProxyProtocol(mask) {
			accepted = newConn
		}
		conn = newConn
	}
	if accepted != nil {
		// The PROXY header's source reaches the outermost connection, also
		// through the masks wrapped around the one that read it, and replaces
		// that of a header sockopt acceptProxyProtocol read before.
		peer, _ := net.PhysicalPeer(source)
		source = net.WithPhysicalPeer(peer, accepted)
	}
	return net.PreservePhysicalPeer(source, conn), nil
}
