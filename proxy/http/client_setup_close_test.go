package http

import (
	"context"
	"crypto/tls"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// heldContext holds the first lookup of a value, which net/http's HTTP/2
// RoundTrip makes for its trace before it opens the stream.
type heldContext struct {
	context.Context
	once  sync.Once
	delay time.Duration
}

func (c *heldContext) Value(key any) any {
	c.once.Do(func() {
		timer := time.NewTimer(c.delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-c.Context.Done():
		}
	})
	return c.Context.Value(key)
}

// A tunnel that takes the cached connection just before its idle timeout and
// reaches RoundTrip after it gets no stream there. The connection, with no
// tunnel left, must still close rather than stay open and unusable.
func TestHTTP2CachedConnectAcrossTheIdleCloseLeavesNoConnection(t *testing.T) {
	saved := http2IdleConnTimeout
	http2IdleConnTimeout = 100 * time.Millisecond
	defer func() { http2IdleConnTimeout = saved }()
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	proxy.EnableHTTP2 = true
	proxy.StartTLS()
	defer proxy.Close()
	dialer := &recordingProxyDialer{address: proxy.Listener.Addr().String(), protocols: []string{"h2"}}
	defer dialer.closeAll()
	client := &Client{parent: &proxyman.Handler{Transport: dialer}}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	first, err := openTunnel(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := openTunnel(&heldContext{Context: ctx, delay: 3 * http2IdleConnTimeout}, client)
	if err == nil {
		_ = next.Close()
	}
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	select {
	case <-dialer.dialed()[0].closed:
	case <-wait.C:
		t.Fatalf("the connection stayed open after a tunnel missed it at the idle timeout (%v)", err)
	}
}

// prefaceGate signals the first write after the TLS handshake: the HTTP/2
// preface.
type prefaceGate struct {
	stdnet.Conn
	armed   atomic.Bool
	started chan struct{}
}

func (g *prefaceGate) Write(b []byte) (int, error) {
	if g.armed.CompareAndSwap(true, false) {
		close(g.started)
	}
	return g.Conn.Write(b)
}

// prefaceDialer hands out a TLS client over socket that has settled on h2.
type prefaceDialer struct{ socket *prefaceGate }

func (d *prefaceDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	conn := xtls.Client(d.socket, &tls.Config{NextProtos: []string{"h2"}, InsecureSkipVerify: true}).(*xtls.Conn)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	d.socket.armed.Store(true)
	return conn, nil
}

// The caller giving up ends a dial whose proxy reads nothing after the TLS
// handshake. The HTTP/2 preface, written with no context as upstream's,
// fits in the socket's buffers; the CONNECT after it follows the context.
func TestHTTP2DialEndsWithItsCallerWhenTheProxyReadsNothing(t *testing.T) {
	certificate := httptest.NewTLSServer(nil)
	defer certificate.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	local, err := stdnet.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	remote, err := listener.Accept()
	if err != nil {
		_ = local.Close()
		t.Fatal(err)
	}
	defer remote.Close()
	defer local.Close()
	socket := &prefaceGate{Conn: local, started: make(chan struct{})}
	client := &Client{parent: &proxyman.Handler{Transport: &prefaceDialer{socket: socket}}}
	defer client.Close()
	caller, cancelCaller := context.WithCancel(ctx)
	defer cancelCaller()
	result := make(chan error, 1)
	go func() {
		tunnel, err := openTunnel(caller, client)
		if tunnel != nil {
			_ = tunnel.Close()
		}
		result <- err
	}()
	server := tls.Server(remote, &tls.Config{NextProtos: []string{"h2"}, Certificates: certificate.TLS.Certificates, SessionTicketsDisabled: true})
	if err := server.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-socket.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancelCaller()
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("the dial opened a tunnel")
		}
	case <-wait.C:
		t.Fatal("the dial kept waiting for a proxy that reads nothing after its caller gave up")
	}
}

// ackGate holds every read of the proxy connection once armed, until ctx
// ends: the proxy's PING ACK for a reset stays unread.
type ackGate struct {
	stdnet.Conn
	ctx       context.Context
	armed     atomic.Bool
	closeOnce sync.Once
	closed    chan struct{}
}

func (g *ackGate) Close() error {
	g.closeOnce.Do(func() { close(g.closed) })
	return g.Conn.Close()
}

func (g *ackGate) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	if g.armed.Load() {
		<-g.ctx.Done()
		return 0, g.ctx.Err()
	}
	return n, err
}

// ackGateDialer puts the gate under the first connection it dials.
type ackGateDialer struct {
	gate    *ackGate
	address string
	dials   atomic.Int32
}

func (d *ackGateDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	var dialer stdnet.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, err
	}
	if d.dials.Add(1) == 1 {
		d.gate.Conn = conn
		conn = d.gate
	}
	return xtls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}), nil
}

// A canceled CONNECT leaves its reset waiting for the proxy's PING ACK, which
// net/http counts as an active stream. The last tunnel ends while the ACK is
// still unread: the idle close must close the connection all the same.
func TestHTTP2ConnectionClosesAfterAResetAndAnIdleTimeout(t *testing.T) {
	saved := http2IdleConnTimeout
	http2IdleConnTimeout = 150 * time.Millisecond
	defer func() { http2IdleConnTimeout = saved }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	held := make(chan struct{})
	var connects atomic.Int32
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var first [3]byte
		if _, err := io.ReadFull(r.Body, first[:]); err != nil {
			return
		}
		if connects.Add(1) == 2 {
			// The second CONNECT gets no answer until its caller gives up.
			close(held)
		} else {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	proxy.EnableHTTP2 = true
	proxy.StartTLS()
	defer proxy.Close()
	defer proxy.CloseClientConnections()
	defer cancel()
	gate := &ackGate{ctx: ctx, closed: make(chan struct{})}
	dialer := &ackGateDialer{gate: gate, address: proxy.Listener.Addr().String()}
	client := &Client{parent: &proxyman.Handler{Transport: dialer}}
	defer client.Close()

	first, err := openTunnel(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	cc := client.cachedH2.h2Conn
	// From here on the client reads nothing from the proxy: the PING ACK of
	// the reset below stays unread for the rest of the test.
	gate.armed.Store(true)
	caller, cancelCaller := context.WithCancel(ctx)
	defer cancelCaller()
	canceled := make(chan error, 1)
	go func() {
		tunnel, err := openTunnel(caller, client)
		if tunnel != nil {
			_ = tunnel.Close()
		}
		canceled <- err
	}()
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancelCaller()
	select {
	case err := <-canceled:
		if err == nil {
			t.Fatal("a canceled CONNECT opened a tunnel")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// The open tunnel's stream and the reset awaiting its ACK.
	if active := cc.State().StreamsActive; active < 2 {
		t.Fatalf("net/http counts %d active streams, want the tunnel and the pending reset", active)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	select {
	case <-gate.closed:
	case <-wait.C:
		t.Fatalf("the connection stayed open with no tunnel and a reset awaiting its ACK: %+v", cc.State())
	}
}

// The idle close of a connection leaves it to a tunnel that took it since:
// a stale close, or one while a tunnel is open, closes nothing.
func TestHTTP2IdleCloseSparesAConnectionWithATunnel(t *testing.T) {
	saved := http2IdleConnTimeout
	http2IdleConnTimeout = time.Hour
	defer func() { http2IdleConnTimeout = saved }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	proxy.EnableHTTP2 = true
	proxy.StartTLS()
	defer proxy.Close()
	defer proxy.CloseClientConnections()
	defer cancel()
	dialer := &recordingProxyDialer{address: proxy.Listener.Addr().String(), protocols: []string{"h2"}}
	defer dialer.closeAll()
	client := &Client{parent: &proxyman.Handler{Transport: dialer}}
	defer client.Close()

	first, err := openTunnel(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	conn := client.cachedH2
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	client.cachedH2Mu.Lock()
	idleSpell := conn.idleGen
	client.cachedH2Mu.Unlock()
	second, err := openTunnel(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	client.closeIdle(conn, idleSpell)
	client.cachedH2Mu.Lock()
	current := conn.idleGen
	client.cachedH2Mu.Unlock()
	client.closeIdle(conn, current)
	if err := conn.h2Conn.Ping(ctx); err != nil {
		t.Fatalf("the idle close took a connection with a tunnel: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	// With no live tunnel, only the generation protects this idle spell.
	client.closeIdle(conn, idleSpell)
	if err := conn.h2Conn.Ping(ctx); err != nil {
		t.Fatalf("a stale callback ended the next idle spell: %v", err)
	}
	client.cachedH2Mu.Lock()
	current = conn.idleGen
	client.cachedH2Mu.Unlock()
	client.closeIdle(conn, current)
	if !conn.h2Conn.State().Closed {
		t.Fatal("the idle close left a connection with no tunnel open")
	}
}
