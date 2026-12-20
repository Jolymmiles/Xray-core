package inbound

import (
	"context"
	"fmt"
	"io"
	stdnet "net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/app/routing"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// blockingPacketConn reads nothing until it is closed, inside a synctest
// bubble.
type blockingPacketConn struct {
	stdnet.PacketConn
	closed chan struct{}
}

func (c *blockingPacketConn) ReadFrom([]byte) (int, stdnet.Addr, error) {
	<-c.closed
	return 0, nil, io.ErrClosedPipe
}

func (c *blockingPacketConn) Close() error {
	close(c.closed)
	return nil
}

func (*blockingPacketConn) LocalAddr() stdnet.Addr {
	return &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 1}
}

// The cleanup of idle sessions and the shutdown of the listener ran on two
// goroutines that shared its lock, and a shutdown that held it while an
// admitted cleanup waited for it never returned. The dispatch loop now runs
// both: Close returns once a cleanup that ended an idle session is done, with
// the session closed.
func TestUDPListenerCloseAfterCleanupOfIdleSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		source := net.UDPDestination(net.LocalHostIP, 40000)
		sessionReader, sessionWriter := pipe.New()
		sessionCtx, sessionCancel := context.WithCancel(ctx)
		session := &udpSessionConn{source: source, reader: sessionReader, writer: sessionWriter, ctx: sessionCtx, cancel: sessionCancel}
		session.updateActivity()
		l := &udpListener{
			ctx:        ctx,
			cancel:     cancel,
			conn:       &blockingPacketConn{closed: make(chan struct{})},
			cache:      make(chan *udp.Packet, 1),
			activeConn: map[net.Destination]*udpSessionConn{source: session},
			done:       make(chan struct{}),
		}
		go l.readLoop()
		go l.dispatchLoop()

		// The first cleanup that finds the session idle runs a period after it
		// went idle.
		time.Sleep(udpSessionIdleTimeout + udpSessionCleanupPeriod)
		synctest.Wait()
		l.mu.Lock()
		sessions := len(l.activeConn)
		l.mu.Unlock()
		if sessions != 0 || sessionCtx.Err() == nil {
			t.Fatalf("after the cleanup the listener holds %d sessions, the idle one canceled: %v", sessions, sessionCtx.Err() != nil)
		}

		closeResult := make(chan error, 1)
		go func() { closeResult <- l.Close() }()
		synctest.Wait()
		select {
		case err := <-closeResult:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("Close did not return after the cleanup")
		}
	})
}

type escapedContextResult struct {
	id         c.ID
	inboundTag string
	doneClosed bool
	err        error
}

type contextEscapingInbound struct {
	useContext chan struct{}
	result     chan escapedContextResult
	expectedID c.ID
}

func (*contextEscapingInbound) Network() []net.Network { return []net.Network{net.Network_TCP} }

func (p *contextEscapingInbound) Process(ctx context.Context, _ net.Network, _ stat.Connection, _ routing.Dispatcher) error {
	p.expectedID = c.IDFromContext(ctx)
	go func() {
		<-p.useContext
		result := escapedContextResult{}
		defer func() {
			if recovered := recover(); recovered != nil {
				result.err = fmt.Errorf("panic while using escaped inbound context: %v", recovered)
			}
			p.result <- result
		}()
		result.id = c.IDFromContext(ctx)
		if inbound := session.InboundFromContext(ctx); inbound != nil {
			result.inboundTag = inbound.Tag
		}
		select {
		case <-ctx.Done():
			result.doneClosed = true
		default:
		}
	}()
	return nil
}

type lifecycleConnection struct{}

func (*lifecycleConnection) Read([]byte) (int, error)          { return 0, io.EOF }
func (*lifecycleConnection) Write(payload []byte) (int, error) { return len(payload), nil }
func (*lifecycleConnection) Close() error                      { return nil }
func (*lifecycleConnection) LocalAddr() stdnet.Addr {
	return &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 1}
}

func (*lifecycleConnection) RemoteAddr() stdnet.Addr {
	return &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 2}
}
func (*lifecycleConnection) SetDeadline(time.Time) error      { return nil }
func (*lifecycleConnection) SetReadDeadline(time.Time) error  { return nil }
func (*lifecycleConnection) SetWriteDeadline(time.Time) error { return nil }

func TestTCPWorkerContextRemainsUsableByAsyncChildAfterProcessReturns(t *testing.T) {
	proxy := &contextEscapingInbound{
		useContext: make(chan struct{}),
		result:     make(chan escapedContextResult, 1),
	}
	worker := testWorker(net.Network_TCP, net.LocalHostIP, proxy, nil)
	worker.handler.Tag = "vless-in"
	worker.handleConnection(context.Background(), new(lifecycleConnection))

	close(proxy.useContext)
	select {
	case result := <-proxy.result:
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.id != proxy.expectedID {
			t.Fatalf("escaped session ID = %d, want %d", result.id, proxy.expectedID)
		}
		if result.inboundTag != "vless-in" {
			t.Fatalf("escaped inbound tag = %q, want vless-in", result.inboundTag)
		}
		if !result.doneClosed {
			t.Fatal("escaped context was not cancelled after connection processing")
		}
	case <-time.After(time.Second):
		t.Fatal("async inbound child did not finish")
	}
}
