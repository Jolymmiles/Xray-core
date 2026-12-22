package inbound

import (
	"context"
	"errors"
	"io"
	stdnet "net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	udpserver "github.com/xtls/xray-core/testing/servers/udp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const closeWait = 5 * time.Second

// readingInbound serves each connection like a copy loop that ignores its
// context: it reads until a read fails, which only closing the connection
// causes.
type readingInbound struct {
	started chan struct{}
	ended   chan error
}

func newReadingInbound() *readingInbound {
	return &readingInbound{started: make(chan struct{}, 8), ended: make(chan error, 8)}
}

func (*readingInbound) Network() []net.Network { return []net.Network{net.Network_TCP} }

func (p *readingInbound) Process(_ context.Context, _ net.Network, conn stat.Connection, _ routing.Dispatcher) error {
	p.started <- struct{}{}
	var err error
	if reader, ok := conn.(buf.Reader); ok {
		for err == nil {
			var mb buf.MultiBuffer
			mb, err = reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
		}
	} else {
		_, err = io.Copy(io.Discard, conn)
		if err == nil {
			err = io.EOF
		}
	}
	p.ended <- err
	return err
}

// contextInbound serves each connection until its context ends, like an
// outbound waiting on a dial or a transport only the context interrupts.
type contextInbound struct {
	started chan struct{}
	ended   chan struct{}
}

func (*contextInbound) Network() []net.Network { return []net.Network{net.Network_TCP} }

func (p *contextInbound) Process(ctx context.Context, _ net.Network, _ stat.Connection, _ routing.Dispatcher) error {
	p.started <- struct{}{}
	<-ctx.Done()
	p.ended <- struct{}{}
	return ctx.Err()
}

func receiveWithin(t *testing.T, channel <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-channel:
	case <-time.After(closeWait):
		t.Fatal(what)
	}
}

// loopbackPair returns the accepted and the dialed end of a TCP connection.
func loopbackPair(t *testing.T) (stdnet.Conn, stdnet.Conn) {
	t.Helper()
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := stdnet.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.Accept()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return server, client
}

func requirePeerSeesEnd(t *testing.T, peer stdnet.Conn, name string) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(closeWait)); err != nil {
		t.Fatal(err)
	}
	_, err := io.Copy(io.Discard, peer)
	var netErr stdnet.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("%s: the connection is still open %v after the worker closed", name, closeWait)
	}
}

// connectionWorker is a started TCP or Unix socket worker and the handler
// its listener serves connections with.
type connectionWorker struct {
	serve func(stat.Connection)
	close func() error
	// stop ends the inbound's context, so a test that fails still releases
	// a Process that waits on it.
	stop context.CancelFunc
}

var connectionWorkerKinds = []string{"tcp", "unix"}

// stubListener stands for a transport listener whose Close waits for the
// handlers it started, as the Hysteria and XHTTP over HTTP/3 hubs do.
type stubListener struct {
	handlers sync.WaitGroup
}

func (*stubListener) Addr() stdnet.Addr { return &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)} }

func (l *stubListener) Close() error {
	l.handlers.Wait()
	return nil
}

func newConnectionWorker(t *testing.T, kind string, proxy interface {
	Network() []net.Network
	Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error
}, listener *stubListener,
) connectionWorker {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	gateway := net.TCPDestination(net.LocalHostIP, 0)
	if kind == "unix" {
		gateway = net.Destination{Network: net.Network_UNIX, Address: net.DomainAddress("/tmp/removed-in.sock")}
	}
	if listener == nil {
		listener = new(stubListener)
	}
	var listenCtx context.Context
	var handler internet.ConnHandler
	w := &inboundWorker{
		gateway: gateway,
		handler: &AlwaysOnInboundHandler{Ctx: ctx, Tag: "removed-in", StreamSettings: &internet.MemoryStreamConfig{}, Proxy: proxy},
		listenFunc: func(ctx context.Context, _ net.Address, _ net.Port, _ *internet.MemoryStreamConfig, h internet.ConnHandler) (internet.Listener, error) {
			listenCtx, handler = ctx, h
			return listener, nil
		},
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	return connectionWorker{
		serve: func(conn stat.Connection) { handler(listenCtx, conn) },
		close: w.Close,
		stop:  stop,
	}
}

// serveInBackground serves conn with worker in a goroutine and returns a
// channel closed once it is done. Cleanup stops the worker's context and
// joins the goroutine.
func serveInBackground(t *testing.T, worker connectionWorker, conn stat.Connection, done func()) <-chan struct{} {
	t.Helper()
	served := make(chan struct{})
	go func() {
		defer close(served)
		if done != nil {
			defer done()
		}
		worker.serve(conn)
	}()
	t.Cleanup(func() {
		worker.stop()
		conn.Close()
		select {
		case <-served:
		case <-time.After(closeWait):
			t.Error("the worker goroutine did not return")
		}
	})
	return served
}

func TestWorkerCloseClosesLiveConnections(t *testing.T) {
	for _, kind := range connectionWorkerKinds {
		t.Run(kind, func(t *testing.T) {
			proxy := newReadingInbound()
			worker := newConnectionWorker(t, kind, proxy, nil)
			server, client := loopbackPair(t)
			served := serveInBackground(t, worker, server, nil)
			receiveWithin(t, proxy.started, "Process did not start")

			if err := worker.close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-proxy.ended:
			case <-time.After(closeWait):
				t.Fatalf("Process still reads its connection %v after the worker closed", closeWait)
			}
			receiveWithin(t, served, "the worker did not finish the connection")
			requirePeerSeesEnd(t, client, kind)
		})
	}
}

func TestWorkerCloseCancelsLiveConnections(t *testing.T) {
	for _, kind := range connectionWorkerKinds {
		t.Run(kind, func(t *testing.T) {
			proxy := &contextInbound{started: make(chan struct{}, 1), ended: make(chan struct{}, 1)}
			worker := newConnectionWorker(t, kind, proxy, nil)
			server, _ := loopbackPair(t)
			served := serveInBackground(t, worker, server, nil)
			receiveWithin(t, proxy.started, "Process did not start")

			if err := worker.close(); err != nil {
				t.Fatal(err)
			}
			receiveWithin(t, proxy.ended, "the context of a live connection was not canceled when the worker closed")
			receiveWithin(t, served, "the worker did not finish the connection")
		})
	}
}

func TestWorkerRefusesConnectionsAfterClose(t *testing.T) {
	for _, kind := range connectionWorkerKinds {
		t.Run(kind, func(t *testing.T) {
			proxy := newReadingInbound()
			worker := newConnectionWorker(t, kind, proxy, nil)
			if err := worker.close(); err != nil {
				t.Fatal(err)
			}
			server, client := loopbackPair(t)
			served := serveInBackground(t, worker, server, nil)
			receiveWithin(t, served, "a closed worker kept serving a late connection")
			select {
			case <-proxy.started:
				t.Fatal("a closed worker passed a late connection to Process")
			default:
			}
			requirePeerSeesEnd(t, client, kind)
		})
	}
}

func TestWorkerCloseEndsConnectionsBeforeWaitingForItsHub(t *testing.T) {
	for _, kind := range connectionWorkerKinds {
		t.Run(kind, func(t *testing.T) {
			proxy := &contextInbound{started: make(chan struct{}, 1), ended: make(chan struct{}, 1)}
			hub := new(stubListener)
			worker := newConnectionWorker(t, kind, proxy, hub)
			closed := make(chan error, 1)
			// Join the Close below last, once cleanup has released the handler.
			t.Cleanup(func() {
				select {
				case <-closed:
				case <-time.After(closeWait):
					t.Error("the worker's Close did not return")
				}
			})
			server, _ := loopbackPair(t)
			hub.handlers.Add(1)
			serveInBackground(t, worker, server, hub.handlers.Done)
			receiveWithin(t, proxy.started, "Process did not start")

			go func() { closed <- worker.close() }()
			select {
			case err := <-closed:
				closed <- err
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(closeWait):
				t.Fatal("the worker waited for its hub before ending the connections the hub waits for")
			}
		})
	}
}

func newUDPTestWorker(t *testing.T, proxy *readingInbound) (*inboundWorker, *stdnet.UDPAddr) {
	t.Helper()
	port := udpserver.PickPort()
	worker := &inboundWorker{
		gateway: net.UDPDestination(net.LocalHostIP, port),
		handler: &AlwaysOnInboundHandler{Ctx: context.Background(), Tag: "removed-in", StreamSettings: &internet.MemoryStreamConfig{}, Proxy: proxy},
	}
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Close() })
	return worker, &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(port)}
}

func sendUDP(t *testing.T, addr *stdnet.UDPAddr) {
	t.Helper()
	client, err := stdnet.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("datagram")); err != nil {
		t.Fatal(err)
	}
}

func TestUDPWorkerCloseEndsLiveSessions(t *testing.T) {
	proxy := newReadingInbound()
	worker, addr := newUDPTestWorker(t, proxy)
	sendUDP(t, addr)
	receiveWithin(t, proxy.started, "the UDP session did not start")

	if err := worker.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-proxy.ended:
	case <-time.After(closeWait):
		t.Fatalf("a UDP session still runs %v after the worker closed", closeWait)
	}
}

func TestUDPListenerOpensNoSessionAfterClose(t *testing.T) {
	worker := &inboundWorker{
		gateway: net.UDPDestination(net.LocalHostIP, 0),
		handler: &AlwaysOnInboundHandler{StreamSettings: &internet.MemoryStreamConfig{}, Proxy: newReadingInbound()},
	}
	l, err := worker.newUDPListener(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	l.cancel()
	_ = l.conn.Close()

	// A datagram the read loop passed on before the listener closed reaches
	// the dispatch loop late.
	payload := buf.New()
	payload.WriteString("late")
	l.handlePacket(&udp.Packet{Payload: payload, Source: net.UDPDestination(net.LocalHostIP, 40000)})

	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.activeConn) != 0 {
		t.Fatalf("a closed UDP listener holds %d sessions", len(l.activeConn))
	}
	if payload.Cap() != 0 {
		t.Fatal("a closed UDP listener kept the late datagram")
	}
}

func TestUDPListenerKeepsANewerSessionOfTheSameSource(t *testing.T) {
	source := net.UDPDestination(net.LocalHostIP, 40000)
	l := &udpListener{activeConn: make(map[net.Destination]*udpSessionConn)}
	ended := &udpSessionConn{source: source}
	newer := &udpSessionConn{source: source}
	// The ended session closes after a datagram from the same source opened a
	// newer session under its source.
	l.activeConn[source] = newer
	l.mu.Lock()
	l.closeConn(ended)
	l.mu.Unlock()
	if l.activeConn[source] != newer {
		t.Fatal("closing an ended session removed the newer session of the same source")
	}
}
