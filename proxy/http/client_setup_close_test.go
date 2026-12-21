package http

import (
	"bufio"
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
// preface, which blocks while the peer reads nothing.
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

// The HTTP/2 preface is written before the tunnel's CONNECT, with no
// context: closing the client and the caller giving up must each end a
// preface the proxy does not read.
func TestHTTP2PrefaceEndsWithTheClientOrItsCaller(t *testing.T) {
	certificate := httptest.NewTLSServer(nil)
	defer certificate.Close()
	for _, tt := range []struct {
		name string
		end  func(*Client, context.CancelFunc) error
	}{
		{name: "client Close", end: func(client *Client, _ context.CancelFunc) error { return client.Close() }},
		{name: "caller cancel", end: func(_ *Client, cancel context.CancelFunc) error { cancel(); return nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			local, remote := stdnet.Pipe()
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
			if err := tt.end(client, cancelCaller); err != nil {
				t.Fatal(err)
			}
			wait := time.NewTimer(5 * time.Second)
			defer wait.Stop()
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("the dial opened a tunnel")
				}
			case <-wait.C:
				t.Fatal("the HTTP/2 preface kept the dial waiting for a proxy that reads nothing")
			}
		})
	}
}

// Close ends a dial whose HTTP/1.1 CONNECT the proxy still holds.
func TestHTTPClientCloseEndsAPendingHTTP11Connect(t *testing.T) {
	entered := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	defer proxy.Close()
	defer proxy.CloseClientConnections()
	client := &Client{parent: &proxyman.Handler{Transport: addressDialer{address: proxy.Listener.Addr().String()}}}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		tunnel, err := openTunnel(ctx, client)
		if tunnel != nil {
			_ = tunnel.Close()
		}
		result <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a CONNECT pending when the client closed opened a tunnel")
		}
	case <-wait.C:
		t.Fatal("Close left the pending HTTP/1.1 CONNECT waiting")
	}
}

// handoffSocket is an HTTP/1.1 proxy socket whose first Close reports that it
// started and waits for proceed before it closes.
type handoffSocket struct {
	stdnet.Conn
	ctx              context.Context
	once             sync.Once
	started, proceed chan struct{}
}

func (s *handoffSocket) Close() error {
	s.once.Do(func() {
		close(s.started)
		select {
		case <-s.proceed:
		case <-s.ctx.Done():
		}
	})
	return s.Conn.Close()
}

func (s *handoffSocket) Dial(context.Context, net.Destination) (stat.Connection, error) {
	return s, nil
}

// Close takes the socket of a CONNECT still in setup; if the proxy accepts the
// tunnel while Close is closing the socket, the dial must fail, not hand the
// caller a tunnel that Close then ends.
func TestHTTPClientCloseRacingAnAcceptedHTTP11Connect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	local, proxy := stdnet.Pipe()
	defer local.Close()
	defer proxy.Close()
	if err := proxy.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	socket := &handoffSocket{Conn: local, ctx: ctx, started: make(chan struct{}), proceed: make(chan struct{})}
	client := &Client{parent: &proxyman.Handler{Transport: socket}}
	type dialed struct {
		tunnel stdnet.Conn
		err    error
	}
	result := make(chan dialed, 1)
	go func() {
		tunnel, err := openTunnel(ctx, client)
		result <- dialed{tunnel, err}
	}()
	request, err := http.ReadRequest(bufio.NewReader(proxy))
	if err != nil {
		t.Fatal(err)
	}
	if request.Method != http.MethodConnect {
		t.Fatalf("the proxy got %s, want CONNECT", request.Method)
	}
	closing := make(chan error, 1)
	go func() { closing <- client.Close() }()
	select {
	case <-socket.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err := io.WriteString(proxy, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	var got dialed
	select {
	case got = <-result:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(socket.proceed)
	select {
	case err := <-closing:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if got.err == nil {
		_ = got.tunnel.Close()
		t.Fatal("the dial handed over a tunnel whose socket Close had taken")
	}
}

// ackGate holds the reads of the proxy connection, once armed, until allow
// closes: the proxy's PING ACK for a reset stays unread.
type ackGate struct {
	stdnet.Conn
	ctx         context.Context
	armed       atomic.Bool
	once        sync.Once
	closeOnce   sync.Once
	closed      chan struct{}
	held, allow chan struct{}
}

func (g *ackGate) Close() error {
	g.closeOnce.Do(func() { close(g.closed) })
	return g.Conn.Close()
}

func (g *ackGate) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	if g.armed.Load() {
		g.once.Do(func() { close(g.held) })
		select {
		case <-g.allow:
		case <-g.ctx.Done():
			return 0, g.ctx.Err()
		}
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
// net/http counts as an active stream; a tunnel then reaches the connection
// after its idle timeout. Once the tunnels end the connection must close.
func TestHTTP2ConnectionClosesAfterAResetAndAnIdleTimeout(t *testing.T) {
	saved := http2IdleConnTimeout
	http2IdleConnTimeout = 150 * time.Millisecond
	defer func() { http2IdleConnTimeout = saved }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	held, ended, third := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var connects atomic.Int32
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var first [3]byte
		if _, err := io.ReadFull(r.Body, first[:]); err != nil {
			return
		}
		switch connects.Add(1) {
		case 2:
			close(held)
			defer close(ended)
		case 3:
			close(third)
			fallthrough
		default:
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
	gate := &ackGate{ctx: ctx, held: make(chan struct{}), allow: make(chan struct{}), closed: make(chan struct{})}
	dialer := &ackGateDialer{gate: gate, address: proxy.Listener.Addr().String()}
	client := &Client{parent: &proxyman.Handler{Transport: dialer}}
	defer client.Close()
	await := func(ch chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	first, err := openTunnel(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	cc := client.cachedH2.h2Conn
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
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
	await(held)
	cancelCaller()
	select {
	case err := <-canceled:
		if err == nil {
			t.Fatal("a canceled CONNECT opened a tunnel")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	await(ended)
	await(gate.held)
	// The late tunnel reaches the connection past its idle timeout, while the
	// ACK is still unread. It may fail there, or reach the proxy and need the
	// connection's reads to finish.
	late := make(chan error, 1)
	go func() {
		tunnel, err := openTunnel(&heldContext{Context: ctx, delay: 3 * http2IdleConnTimeout}, client)
		if err == nil {
			_ = tunnel.Close()
		}
		late <- err
	}()
	select {
	case <-third:
		close(gate.allow)
		select {
		case <-late:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	case <-late:
		close(gate.allow)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	select {
	case <-gate.closed:
	case <-wait.C:
		t.Fatalf("the connection stayed open with no tunnel: %+v", cc.State())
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
