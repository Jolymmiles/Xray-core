package udphop

import (
	"context"
	"io"
	stdnet "net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type closeRecorder struct {
	stdnet.PacketConn
	once   sync.Once
	closed chan struct{}
}

func (c *closeRecorder) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

// The conn dials its sockets itself, so it closes them when its owner, the
// outbound, ends: only the hopping stopped, and a reader stayed blocked on an
// open socket.
func TestUDPHopConnClosesWithItsOwner(t *testing.T) {
	owner, endOwner := context.WithCancel(context.Background())
	defer endOwner()
	dialed := make(chan *closeRecorder, 1)
	dest := net.UDPDestination(net.LocalHostIP, 443)
	conn, err := NewUDPHopConn(context.Background(), &Config{IntervalMin: 60, IntervalMax: 60, Local: true}, &dest, &internet.MaskDialer{
		OwnerCtx: owner,
		DialUDP: func(context.Context, net.Destination) (net.PacketConn, net.Addr, error) {
			local, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			socket := &closeRecorder{PacketConn: local, closed: make(chan struct{})}
			dialed <- socket
			return socket, &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 443}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	read := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 64))
		read <- err
	}()

	endOwner()
	select {
	case <-(<-dialed).closed:
	case <-time.After(5 * time.Second):
		t.Error("the socket stayed open after the owner ended")
	}
	select {
	case err := <-read:
		if err != io.ErrClosedPipe {
			t.Errorf("ReadFrom after the owner ended = %v, want %v", err, io.ErrClosedPipe)
		}
	case <-time.After(5 * time.Second):
		t.Error("ReadFrom stayed blocked after the owner ended")
	}
}
