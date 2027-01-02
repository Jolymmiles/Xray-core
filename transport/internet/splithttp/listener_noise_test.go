package splithttp

import (
	"context"
	gotls "crypto/tls"
	stdnet "net"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// The XHTTP/3 listener closes within a second or so, whatever the noise mask
// has to send first. Anyone can start a handshake, and the first answer to it
// waits out a plan that may last for minutes.
func TestHTTP3ListenerCloseDoesNotWaitForNoise(t *testing.T) {
	settings := h3TestSettings(t)
	settings.FinalMask = internet.NewFinalMask(nil, []internet.UDPMask{&noise.Config{Items: []*noise.Item{{Packet: make([]byte, 20), DelayMin: 10000, DelayMax: 10000}}}}, nil)
	listener, err := ListenXH(context.Background(), net.LocalHostIP, net.Port(reserveUDPPort(t)), settings, func(_ context.Context, conn stat.Connection) { _ = conn.Close() })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	socket, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	client := &answeredConn{PacketConn: socket, answered: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go quic.Dial(ctx, client, listener.Addr(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	select {
	case <-client.answered:
	case <-time.After(5 * time.Second):
		t.Fatal("no noise came")
	}
	closed := make(chan error, 1)
	go func() { closed <- listener.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the listener waits for the noise")
	}
}

// answeredConn tells of the first datagram that comes.
type answeredConn struct {
	stdnet.PacketConn
	answered chan struct{}
	once     sync.Once
}

func (c *answeredConn) ReadFrom(p []byte) (int, stdnet.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.once.Do(func() { close(c.answered) })
	}
	return n, addr, err
}
