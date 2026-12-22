package internet

import (
	"context"
	gonet "net"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

type physicalPeerMask struct{}

func (physicalPeerMask) WrapConnClient(_ context.Context, conn net.Conn, _ *net.Destination, _ *MaskDialer) (net.Conn, error) {
	return &physicalPeerMaskConn{Conn: conn}, nil
}

func (physicalPeerMask) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return &physicalPeerMaskConn{Conn: conn}, nil
}

type physicalPeerMaskConn struct {
	net.Conn
}

func TestTCPMaskPreservesPhysicalPeer(t *testing.T) {
	server, client := gonet.Pipe()
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	source := net.CapturePhysicalPeer(&maskPeerAddressConn{
		Conn:   server,
		remote: &gonet.TCPAddr{IP: gonet.ParseIP("192.0.2.19"), Port: 8443},
	})
	listener := &finalMaskTCPListener{Listener: &maskSingleConnListener{conn: source}, ctx: t.Context(), tcpMasks: []TCPMask{physicalPeerMask{}}}
	wrapper, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	peer, ok := net.PhysicalPeer(wrapper)
	if !ok || peer.String() != "192.0.2.19:8443" {
		t.Fatalf("physical peer after mask = %v, ok=%v", peer, ok)
	}
}

type maskPeerAddressConn struct {
	net.Conn
	remote net.Addr
}

func (c *maskPeerAddressConn) RemoteAddr() net.Addr { return c.remote }

type maskSingleConnListener struct {
	net.Listener
	conn net.Conn
}

func (l *maskSingleConnListener) Accept() (net.Conn, error) { return l.conn, nil }
