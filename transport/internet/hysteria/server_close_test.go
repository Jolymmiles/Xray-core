package hysteria

import (
	"context"
	gotls "crypto/tls"
	"errors"
	stdnet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// A listener that closed dropped its connections without a word, so a client,
// or a visitor of the masquerade, learned of a stopped server only from its
// idle timeout, 30 seconds by default. Each now gets a CONNECTION_CLOSE
// (Hysteria 2.14.2, apernet/hysteria#1760).
func TestHysteriaListenerCloseTellsItsPeers(t *testing.T) {
	settings := hysteriaTestSettings(t)
	listener, err := Listen(context.Background(), net.LocalHostIP, 0, settings, func(_ context.Context, conn stat.Connection) { _ = conn.Close() })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var conns []*quic.Conn
	for range 3 {
		conn, err := quic.DialAddr(ctx, listener.Addr().(*stdnet.UDPAddr).String(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseWithError(0, "")
		// The server's control stream: the listener serves the connection.
		if _, err := conn.AcceptUniStream(ctx); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	for _, conn := range conns {
		select {
		case <-conn.Context().Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the listener closed and told its peer nothing")
		}
		var closed *quic.ApplicationError
		if err := context.Cause(conn.Context()); !errors.As(err, &closed) || !closed.Remote || closed.ErrorCode != closeErrCodeOK {
			t.Errorf("the connection ended with %v, want the server's close with %#x", err, closeErrCodeOK)
		}
	}
}

// tokenSignal is a client's token store that reports each token it is given.
type tokenSignal chan struct{}

func (tokenSignal) Pop(string) *quic.ClientToken { return nil }

func (s tokenSignal) Put(string, *quic.ClientToken) {
	select {
	case s <- struct{}{}:
	default:
	}
}

// The worker of an inbound cancels its context before it closes the listener.
// The listener stopped to accept with the context, so a connection that
// finished its handshake after that was dropped without a word.
func TestHysteriaListenerCloseTellsAPeerItHasNotAccepted(t *testing.T) {
	worker, stop := context.WithCancel(context.Background())
	defer stop()
	listener, err := Listen(worker, net.LocalHostIP, 0, hysteriaTestSettings(t), func(_ context.Context, conn stat.Connection) { _ = conn.Close() })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	stop()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tokens := make(tokenSignal, 8)
	conn, err := quic.DialAddr(ctx, listener.Addr().(*stdnet.UDPAddr).String(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true, TokenStore: tokens})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	// The server sends a token once its side of the handshake is complete.
	select {
	case <-tokens:
	case <-ctx.Done():
		t.Fatal("the server does not complete the handshake")
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the listener closed and told its peer nothing")
	}
	var closed *quic.ApplicationError
	if err := context.Cause(conn.Context()); !errors.As(err, &closed) || !closed.Remote || closed.ErrorCode != closeErrCodeOK {
		t.Errorf("the connection ended with %v, want the server's close with %#x", err, closeErrCodeOK)
	}
}

// heldWrites is a mask whose writes wait, once held, until the socket closes.
// The noise mask does so for as long as the delays of its plan last.
type heldWrites struct {
	stdnet.PacketConn
	held      atomic.Bool
	closed    chan struct{}
	closeOnce sync.Once
}

func (*heldWrites) UDP() {}

func (h *heldWrites) WrapPacketConnClient(context.Context, stdnet.PacketConn, *net.Destination, *internet.MaskDialer) (stdnet.PacketConn, error) {
	return nil, errors.ErrUnsupported
}

func (h *heldWrites) WrapPacketConnServer(_ context.Context, conn stdnet.PacketConn) (stdnet.PacketConn, error) {
	h.PacketConn = conn
	return h, nil
}

func (h *heldWrites) WriteTo(p []byte, addr stdnet.Addr) (int, error) {
	if h.held.Load() {
		<-h.closed
	}
	return h.PacketConn.WriteTo(p, addr)
}

func (h *heldWrites) Close() error {
	h.closeOnce.Do(func() { close(h.closed) })
	return h.PacketConn.Close()
}

// A restart of the server waits for the word to its clients, but not for as
// long as a mask holds it back.
func TestHysteriaListenerCloseDoesNotWaitForAMask(t *testing.T) {
	mask := &heldWrites{closed: make(chan struct{})}
	settings := hysteriaTestSettings(t)
	settings.FinalMask = internet.NewFinalMask(nil, []internet.UDPMask{mask}, nil)
	listener, err := Listen(context.Background(), net.LocalHostIP, 0, settings, func(_ context.Context, conn stat.Connection) { _ = conn.Close() })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	defer mask.closeOnce.Do(func() { close(mask.closed) }) // before the listener
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, listener.Addr().(*stdnet.UDPAddr).String(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	if _, err := conn.AcceptUniStream(ctx); err != nil {
		t.Fatal(err)
	}
	mask.held.Store(true)
	done := make(chan error, 1)
	go func() { done <- listener.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Close = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the listener waits for the mask")
	}
}
