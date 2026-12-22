package filter

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/transport/internet"
)

// discardLog keeps the default logger's goroutine out of the synctest bubbles.
type discardLog struct{}

func (discardLog) Handle(log.Message) {}

// queueListener hands out the connections and errors of its queue.
type queueListener struct {
	queue  chan accepted
	closed chan struct{}
}

func newQueueListener() *queueListener {
	return &queueListener{queue: make(chan accepted), closed: make(chan struct{})}
}

func (l *queueListener) Accept() (net.Conn, error) {
	select {
	case next := <-l.queue:
		return next.conn, next.err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *queueListener) Close() error   { close(l.closed); return nil }
func (l *queueListener) Addr() net.Addr { return &net.TCPAddr{} }

// connect queues a connection from ip that must start with a PROXY header,
// and returns its client end.
func (l *queueListener) connect(ip string) net.Conn {
	server, client := net.Pipe()
	socket := sourceConn(ip)
	socket.Conn = server
	l.queue <- accepted{conn: internet.AcceptProxyProtocol(socket)}
	return client
}

func proxiedFilter(t *testing.T, limit int) (*queueListener, *proxiedListener) {
	t.Helper()
	f, err := (&Config{AllowedSourceIps: testConfig(t, "198.51.100.0/24").BlockedSourceIps}).buildFilter()
	if err != nil {
		t.Fatal(err)
	}
	log.RegisterHandler(discardLog{})
	inner := newQueueListener()
	return inner, newProxiedListener(inner, f, limit)
}

const allowedHeader = "PROXY TCP4 198.51.100.7 203.0.113.1 1234 443\r\n"

func closedByServer(client net.Conn) bool {
	_, err := client.Read(make([]byte, 1))
	return errors.Is(err, io.EOF)
}

// A header that never comes ends its connection at the header's timeout,
// although the socket's address is on the allowlist. Its slot is free then.
func TestProxiedListenerBoundsTheHeadersItWaitsFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner, l := proxiedFilter(t, 2)
		defer l.Close()
		start := time.Now()
		first, second := inner.connect("198.51.100.1"), inner.connect("198.51.100.1")
		third := make(chan net.Conn)
		go func() { third <- inner.connect("192.0.2.1") }()
		synctest.Wait()
		select {
		case <-third:
			t.Fatal("the listener accepted a connection above its limit")
		default:
		}
		if !closedByServer(first) || !closedByServer(second) {
			t.Fatal("a connection without a header was not closed")
		}
		if waited := time.Since(start); waited != 10*time.Second {
			t.Fatalf("the silent connections were closed after %v, want 10s", waited)
		}
		go io.WriteString(<-third, allowedHeader)
		if conn, err := l.Accept(); err != nil || conn.RemoteAddr().String() != "198.51.100.7:1234" {
			t.Fatalf("Accept() = %v, %v", conn, err)
		}
	})
}

// Close ends the header reads and closes what Accept has not returned, a
// connection that waits for Accept among it.
func TestProxiedListenerCloseEndsItsConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner, l := proxiedFilter(t, 4)
		reading, waiting := inner.connect("192.0.2.1"), inner.connect("192.0.2.1")
		if _, err := io.WriteString(waiting, allowedHeader); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		if !closedByServer(reading) || !closedByServer(waiting) {
			t.Error("Close left a connection open")
		}
		// The hubs end their accept loops on an error that says so.
		if conn, err := l.Accept(); conn != nil || !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept after Close = %v, %v", conn, err)
		}
		if err := l.Close(); err != nil {
			t.Errorf("the second Close = %v", err)
		}
	})
}

// Close also ends an Accept that waits, and the wait for a free slot.
func TestProxiedListenerCloseEndsAccept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner, l := proxiedFilter(t, 1)
		silent := inner.connect("192.0.2.1")
		ended := make(chan error)
		go func() {
			_, err := l.Accept()
			ended <- err
		}()
		synctest.Wait()
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-ended; !errors.Is(err, net.ErrClosed) {
			t.Errorf("the waiting Accept = %v", err)
		}
		if !closedByServer(silent) {
			t.Error("Close left the silent connection open")
		}
	})
}

// An error of the listener below reaches the hub as it is, one for each
// Accept, and the listener goes on: the hubs pause after some of them.
func TestProxiedListenerPassesAcceptErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner, l := proxiedFilter(t, 1)
		defer l.Close()
		tooMany := errors.New("accept: too many open files")
		for range 2 {
			inner.queue <- accepted{err: tooMany}
			if conn, err := l.Accept(); conn != nil || err != tooMany {
				t.Fatalf("Accept() = %v, %v, want %v", conn, err, tooMany)
			}
		}
		go io.WriteString(inner.connect("192.0.2.1"), allowedHeader)
		if conn, err := l.Accept(); err != nil || conn == nil {
			t.Fatalf("Accept() after an error = %v, %v", conn, err)
		}
	})
}

// closeCounter counts the closes of a connection.
type closeCounter struct {
	net.Conn
	closes *atomic.Int32
}

func (c closeCounter) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestProxiedListenerClosesAWaitingConnectionOnce(t *testing.T) {
	inner, l := proxiedFilter(t, 1)
	server, client := net.Pipe()
	defer client.Close()
	var closes atomic.Int32
	inner.queue <- accepted{conn: internet.AcceptProxyProtocol(closeCounter{server, &closes})}
	// The start of a version 2 header: the listener waits for the rest.
	if _, err := client.Write([]byte("\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got := closes.Load(); got != 1 {
		t.Fatalf("the connection was closed %d times", got)
	}
}
