package hysteria

import (
	"context"
	gotls "crypto/tls"
	"errors"
	stdnet "net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// The listener closes within a second or so, whatever the noise mask
// has to send first. Anyone can start a handshake, and the first answer to it
// waits out a plan that may last for minutes.
func TestHysteriaListenerCloseDoesNotWaitForNoise(t *testing.T) {
	settings := hysteriaTestSettings(t)
	settings.FinalMask = internet.NewFinalMask(nil, []internet.UDPMask{&noise.Config{Items: []*noise.Item{{Packet: make([]byte, 20), DelayMin: 10000, DelayMax: 10000}}}}, nil)
	listener, err := Listen(context.Background(), net.LocalHostIP, 0, settings, func(_ context.Context, conn stat.Connection) { _ = conn.Close() })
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

// A client in its handshake takes the word from nobody else.
func TestHysteriaListenerCloseTellsPeersBesideAHandshake(t *testing.T) {
	script := filepath.Join(t.TempDir(), "noise.lua")
	if err := os.WriteFile(script, []byte(`local peers = 0
function HandleNoise(plan, address)
	peers = peers + 1
	if peers > 1 then plan:Add("\0", 10000) end
end`), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := hysteriaTestSettings(t)
	settings.FinalMask = internet.NewFinalMask(nil, []internet.UDPMask{&noise.Config{Script: script}}, nil)
	listener, err := Listen(context.Background(), net.LocalHostIP, 0, settings, func(_ context.Context, conn stat.Connection) { _ = conn.Close() })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	served, err := quic.DialAddr(ctx, listener.Addr().String(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer served.CloseWithError(0, "")
	if _, err := served.AcceptUniStream(ctx); err != nil {
		t.Fatal(err)
	}
	socket, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	client := &answeredConn{PacketConn: socket, answered: make(chan struct{})}
	go quic.Dial(ctx, client, listener.Addr(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	select {
	case <-client.answered:
	case <-ctx.Done():
		t.Fatal("no noise came")
	}
	if err := listener.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
	select {
	case <-served.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the client that is served is told nothing")
	}
	var closed *quic.ApplicationError
	if err := context.Cause(served.Context()); !errors.As(err, &closed) || !closed.Remote || closed.ErrorCode != closeErrCodeOK {
		t.Errorf("the connection ended with %v, want the server's close with %#x", err, closeErrCodeOK)
	}
}
