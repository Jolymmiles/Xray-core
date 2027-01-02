package net

import (
	"net/netip"
	"slices"
	"syscall"
)

type physicalPeerConn struct {
	Conn
	peer                    Addr
	acceptedProxyPeer       netip.Addr
	acceptedProxyPeerSource acceptedProxyPeerSource
}

type acceptedProxyPeerSource interface {
	AcceptedProxyPeer() netip.Addr
}

func (c *physicalPeerConn) PhysicalPeer() Addr {
	return clonePhysicalPeer(c.peer)
}

func (c *physicalPeerConn) AcceptedProxyPeer() netip.Addr {
	if peer := canonicalAcceptedProxyPeer(c.acceptedProxyPeer); peer.IsValid() {
		return peer
	}
	if c.acceptedProxyPeerSource == nil {
		return netip.Addr{}
	}
	return canonicalAcceptedProxyPeer(c.acceptedProxyPeerSource.AcceptedProxyPeer())
}

func (c *physicalPeerConn) acceptedProxyPeerProvider() acceptedProxyPeerSource {
	if c == nil {
		return nil
	}
	if c.acceptedProxyPeer.IsValid() || c.acceptedProxyPeerSource != nil {
		return c
	}
	return acceptedProxyPeerSourceFromConn(c.Conn)
}

func (c *physicalPeerConn) NetConn() Conn { return c.Conn }

type physicalPeerSyscallConn struct {
	*physicalPeerConn
	syscall.Conn
}

type closeWriteConn interface {
	CloseWrite() error
}

type physicalPeerCloseWriteConn struct {
	*physicalPeerConn
	closeWriteConn
}

type physicalPeerSyscallCloseWriteConn struct {
	*physicalPeerConn
	syscall.Conn
	closeWriteConn
}

// PhysicalPeer returns the immutable server-observed peer carried separately
// from a connection's effective RemoteAddr.
func PhysicalPeer(conn Conn) (Addr, bool) {
	carrier, ok := conn.(interface{ PhysicalPeer() Addr })
	if ok {
		peer := clonePhysicalPeer(carrier.PhysicalPeer())
		return peer, peer != nil
	}
	if wrapper, ok := conn.(interface{ NetConn() Conn }); ok {
		return PhysicalPeer(wrapper.NetConn())
	}
	return nil, false
}

// AcceptedProxyPeer returns the immutable source captured from a successfully
// parsed PROXY header. It is carried separately from both PhysicalPeer and the
// connection's routing-visible RemoteAddr.
func AcceptedProxyPeer(conn Conn) (netip.Addr, bool) {
	if conn == nil {
		return netip.Addr{}, false
	}
	if source, ok := conn.(acceptedProxyPeerSource); ok {
		peer := canonicalAcceptedProxyPeer(source.AcceptedProxyPeer())
		if peer.IsValid() {
			return peer, true
		}
	}
	if wrapper, ok := conn.(interface{ NetConn() Conn }); ok {
		nested := wrapper.NetConn()
		if nested != nil && nested != conn {
			return AcceptedProxyPeer(nested)
		}
	}
	return netip.Addr{}, false
}

// ReadsProxyHeader reports whether conn starts with a PROXY header, without
// waiting for it.
func ReadsProxyHeader(conn Conn) bool { return acceptedProxyPeerSourceFromConn(conn) != nil }

// HasProxyHeader waits for the PROXY header that conn starts with and reports
// whether it is valid. RemoteAddr and AcceptedProxyPeer do not tell: after a
// bad header, as after one without a source, they fall back to the connection
// that carried it. A connection that reads no PROXY header has none.
func HasProxyHeader(conn Conn) bool {
	source := acceptedProxyPeerSourceFromConn(conn)
	for {
		switch s := source.(type) {
		case interface{ HasProxyHeader() bool }:
			return s.HasProxyHeader()
		case *physicalPeerConn:
			source = s.acceptedProxyPeerSource
		default:
			return false
		}
	}
}

// CapturePhysicalPeer freezes the current RemoteAddr on a connection. That of
// a connection with a PROXY header is the header's source, not a physical
// peer, and asking for it waits for the header: such a connection, for example
// from an abstract Unix socket, whose peer has no address, stays without one.
func CapturePhysicalPeer(conn Conn) Conn {
	if conn == nil {
		return nil
	}
	if _, ok := PhysicalPeer(conn); ok || acceptedProxyPeerSourceFromConn(conn) != nil {
		return conn
	}
	peer := clonePhysicalPeer(conn.RemoteAddr())
	if peer == nil {
		return conn
	}
	return withPhysicalPeer(peer, conn)
}

// PreservePhysicalPeer copies captured provenance across a connection wrapper.
func PreservePhysicalPeer(source, wrapped Conn) Conn {
	if wrapped == nil {
		return nil
	}
	peer, hasPhysicalPeer := PhysicalPeer(source)
	acceptedProxyPeerSource := acceptedProxyPeerSourceFromConn(source)
	if !hasPhysicalPeer && acceptedProxyPeerSource == nil {
		return wrapped
	}
	return withPeerProvenance(peer, netip.Addr{}, acceptedProxyPeerSource, wrapped)
}

// WithPhysicalPeer attaches already captured provenance to a virtual connection.
func WithPhysicalPeer(peer Addr, wrapped Conn) Conn {
	if wrapped == nil {
		return nil
	}
	peer = clonePhysicalPeer(peer)
	if peer == nil {
		return wrapped
	}
	return withPeerProvenance(peer, netip.Addr{}, acceptedProxyPeerSourceFromConn(wrapped), wrapped)
}

func withPhysicalPeer(peer Addr, conn Conn) Conn {
	return withPeerProvenance(peer, netip.Addr{}, acceptedProxyPeerSourceFromConn(conn), conn)
}

// WithPeerProvenance attaches both the raw server-observed peer and an already
// canonical accepted PROXY source to a virtual connection.
func WithPeerProvenance(peer Addr, acceptedProxyPeer netip.Addr, wrapped Conn) Conn {
	if wrapped == nil {
		return nil
	}
	return withPeerProvenance(peer, acceptedProxyPeer, nil, wrapped)
}

func withPeerProvenance(peer Addr, acceptedProxyPeer netip.Addr, acceptedProxyPeerSource acceptedProxyPeerSource, conn Conn) Conn {
	if acceptedProxyPeerSource == nil && !acceptedProxyPeer.IsValid() {
		acceptedProxyPeerSource = acceptedProxyPeerSourceFromConn(conn)
	}
	carrier := &physicalPeerConn{
		Conn:                    conn,
		peer:                    clonePhysicalPeer(peer),
		acceptedProxyPeer:       canonicalAcceptedProxyPeer(acceptedProxyPeer),
		acceptedProxyPeerSource: acceptedProxyPeerSource,
	}
	syscallConn, hasSyscall := conn.(syscall.Conn)
	closeWriter, hasCloseWrite := conn.(closeWriteConn)
	if !hasCloseWrite {
		if raw, ok := conn.(interface{ Raw() Conn }); ok {
			closeWriter, hasCloseWrite = raw.Raw().(closeWriteConn)
		}
	}
	switch {
	case hasSyscall && hasCloseWrite:
		return &physicalPeerSyscallCloseWriteConn{physicalPeerConn: carrier, Conn: syscallConn, closeWriteConn: closeWriter}
	case hasSyscall:
		return &physicalPeerSyscallConn{physicalPeerConn: carrier, Conn: syscallConn}
	case hasCloseWrite:
		return &physicalPeerCloseWriteConn{physicalPeerConn: carrier, closeWriteConn: closeWriter}
	}
	return carrier
}

func acceptedProxyPeerSourceFromConn(conn Conn) acceptedProxyPeerSource {
	if conn == nil {
		return nil
	}
	if carrier, ok := conn.(interface {
		acceptedProxyPeerProvider() acceptedProxyPeerSource
	}); ok {
		return carrier.acceptedProxyPeerProvider()
	}
	if source, ok := conn.(acceptedProxyPeerSource); ok {
		return source
	}
	if wrapper, ok := conn.(interface{ NetConn() Conn }); ok {
		nested := wrapper.NetConn()
		if nested != nil && nested != conn {
			return acceptedProxyPeerSourceFromConn(nested)
		}
	}
	return nil
}

// UnwrapPhysicalPeer removes only the provenance wrapper.
func UnwrapPhysicalPeer(conn Conn) Conn {
	switch conn := conn.(type) {
	case *physicalPeerSyscallCloseWriteConn:
		return conn.physicalPeerConn.Conn
	case *physicalPeerCloseWriteConn:
		return conn.physicalPeerConn.Conn
	case *physicalPeerSyscallConn:
		return conn.physicalPeerConn.Conn
	case *physicalPeerConn:
		return conn.Conn
	default:
		return conn
	}
}

// CopyPhysicalPeer returns a value-owned supported network address.
func CopyPhysicalPeer(peer Addr) (Addr, bool) {
	peer = clonePhysicalPeer(peer)
	return peer, peer != nil
}

// CanonicalPhysicalPeer removes transport details and rejects peers that
// cannot identify a remote network host.
func CanonicalPhysicalPeer(peer Addr) (netip.Addr, bool) {
	var ip IP
	switch peer := peer.(type) {
	case *TCPAddr:
		ip = peer.IP
	case *UDPAddr:
		ip = peer.IP
	case *IPAddr:
		ip = peer.IP
	default:
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() {
		return netip.Addr{}, false
	}
	return addr, true
}

func canonicalAcceptedProxyPeer(peer netip.Addr) netip.Addr {
	peer = peer.Unmap()
	if !peer.IsValid() || peer.IsUnspecified() || peer.IsLoopback() {
		return netip.Addr{}
	}
	return peer
}

func clonePhysicalPeer(peer Addr) Addr {
	switch peer := peer.(type) {
	case *TCPAddr:
		if peer == nil {
			return nil
		}
		return &TCPAddr{IP: slices.Clone(peer.IP), Port: peer.Port, Zone: peer.Zone}
	case *UDPAddr:
		if peer == nil {
			return nil
		}
		return &UDPAddr{IP: slices.Clone(peer.IP), Port: peer.Port, Zone: peer.Zone}
	case *IPAddr:
		if peer == nil {
			return nil
		}
		return &IPAddr{IP: slices.Clone(peer.IP), Zone: peer.Zone}
	default:
		return nil
	}
}
