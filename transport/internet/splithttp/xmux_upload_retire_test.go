package splithttp

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// gatedUploadConn holds its first write until allow closes, and reports how
// the write ended.
type gatedUploadConn struct {
	net.Conn
	ctx     context.Context
	once    sync.Once
	closed  chan struct{}
	started chan struct{}
	allow   chan struct{}
	result  chan error
}

func (g *gatedUploadConn) Close() error {
	g.once.Do(func() { close(g.closed) })
	return g.Conn.Close()
}

func (g *gatedUploadConn) Write(b []byte) (int, error) {
	close(g.started)
	select {
	case <-g.closed:
		g.result <- net.ErrClosed
		return 0, net.ErrClosed
	case <-g.ctx.Done():
		g.result <- g.ctx.Err()
		return 0, g.ctx.Err()
	case <-g.allow:
	}
	n, err := g.Conn.Write(b)
	g.result <- err
	return n, err
}

// With hMaxRequestTimes 1 every POST retires its upload client. The second
// POST retires the first one's client while the first still writes its
// request: the client must close only after that POST ends.
func TestXMUXRetirementKeepsAnHTTP11UploadInFlight(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	posts := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
			return
		}
		body, err := io.ReadAll(r.Body)
		if err == nil {
			posts <- string(body)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	defer server.CloseClientConnections()

	config := &Config{Mode: "packet-up", Xmux: &XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 1, To: 1}}}
	settings := &internet.MemoryStreamConfig{ProtocolSettings: config}
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port))
	transport, err := NewDialer(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	d := transport.(*dialer)
	defer d.Close()

	gate := &gatedUploadConn{
		ctx:     ctx,
		closed:  make(chan struct{}),
		started: make(chan struct{}),
		allow:   make(chan struct{}),
		result:  make(chan error, 1),
	}
	clients := 0
	d.xmux[dialerConf{dest, settings}] = NewXmuxManager(config.Xmux, func() XmuxConn {
		clients++
		client := createHTTPClient(ctx, dest, settings, nil).(*DefaultDialerClient)
		if clients == 2 { // the first upload client; the first is the GET's
			dial := client.dialUploadConn
			client.dialUploadConn = func(ctx context.Context) (net.Conn, error) {
				conn, err := dial(ctx)
				if err != nil {
					return nil, err
				}
				gate.Conn = conn
				return gate, nil
			}
		}
		return client
	})

	conn, err := d.Dial(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gate.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer gate.Close()
	if _, err := conn.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-posts:
		if got != "second" {
			t.Fatalf("the server got %q first, want the second POST while the first is held", got)
		}
	case err := <-gate.result:
		t.Fatalf("retiring the client ended the POST it was writing: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(gate.allow)
	select {
	case err := <-gate.result:
		if err != nil {
			t.Fatalf("retiring the client ended the POST it was writing: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case got := <-posts:
		if got != "first" {
			t.Fatalf("the server got %q, want the first POST", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// XMUX retired the first POST's client: it closes, with its socket, once
	// that POST ends.
	select {
	case <-gate.closed:
	case <-ctx.Done():
		t.Fatal("the retired client stayed open after its last POST")
	}
}

// The same over HTTP/2: the first POST's client is retired while the server
// holds its response, and the POST must still get it.
func TestXMUXRetirementKeepsAnHTTP2UploadAwaitingItsResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	first, second, allow := make(chan struct{}), make(chan struct{}), make(chan struct{})
	firstEnded := make(chan error, 1)
	var firstPeer atomic.Value
	firstClosed := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("got HTTP/%d.%d, want HTTP/2", r.ProtoMajor, r.ProtoMinor)
			return
		}
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		switch string(body) {
		case "first":
			firstPeer.Store(r.RemoteAddr)
			close(first)
			select {
			case <-r.Context().Done():
				firstEnded <- r.Context().Err()
				return
			case <-allow:
				firstEnded <- nil
			case <-ctx.Done():
				return
			}
		case "second":
			close(second)
		}
		w.WriteHeader(http.StatusOK)
	}))
	server.EnableHTTP2 = true
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateClosed && firstPeer.Load() == conn.RemoteAddr().String() {
			close(firstClosed)
		}
	}
	server.StartTLS()
	defer server.Close()
	defer server.CloseClientConnections()

	config := &Config{Mode: "packet-up", Host: server.Listener.Addr().String(), Xmux: &XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 1, To: 1}}}
	// The client's own transport, as shipped: its connections close with it.
	pin := sha256.Sum256(server.Certificate().Raw)
	settings := &internet.MemoryStreamConfig{ProtocolSettings: config, SecuritySettings: &xtls.Config{NextProtocol: []string{"h2"}, PinnedPeerCertSha256: [][]byte{pin[:]}}}
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port))
	transport, err := NewDialer(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	d := transport.(*dialer)
	defer d.Close()
	d.xmux[dialerConf{dest, settings}] = NewXmuxManager(config.Xmux, func() XmuxConn {
		return createHTTPClient(ctx, dest, settings, nil)
	})

	conn, err := d.Dial(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-first:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err := conn.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-second:
	case err := <-firstEnded:
		t.Fatalf("retiring the client ended the POST awaiting its response: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(allow)
	select {
	case err := <-firstEnded:
		if err != nil {
			t.Fatalf("retiring the client ended the POST awaiting its response: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// XMUX retired the first POST's client: its connection closes once the
	// POST has its response.
	select {
	case <-firstClosed:
	case <-ctx.Done():
		t.Fatal("the retired client stayed open after its last POST")
	}
}

// closeCountingXmuxConn counts its Close calls.
type closeCountingXmuxConn struct{ closes atomic.Int32 }

func (c *closeCountingXmuxConn) IsClosed() bool { return c.closes.Load() > 0 }

func (c *closeCountingXmuxConn) Close() error {
	c.closes.Add(1)
	return nil
}

// A client retired while a POST is in flight closes when that POST ends,
// and refuses a POST that starts after the retirement.
func TestXMUXRetiredClientClosesAfterItsLastUpload(t *testing.T) {
	conn := new(closeCountingXmuxConn)
	manager := NewXmuxManager(&XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 1, To: 1}}, func() XmuxConn { return conn })
	client := manager.GetXmuxClient(t.Context())
	if !client.tryAddUpload() {
		t.Fatal("a new client refused a POST")
	}
	client.LeftRequests.Store(0)
	if next := manager.GetXmuxClient(t.Context()); next == client {
		t.Fatal("XMUX kept a client without requests left")
	}
	if got := conn.closes.Load(); got != 0 {
		t.Fatalf("XMUX closed the retired client %d times while its POST ran", got)
	}
	if client.tryAddUpload() {
		t.Fatal("the retired client took another POST")
	}
	if got := conn.closes.Load(); got != 0 {
		t.Fatalf("a refused POST closed the client %d times while another ran", got)
	}
	client.doneUpload()
	if got := conn.closes.Load(); got != 1 {
		t.Fatalf("the retired client closed %d times after its last POST, want 1", got)
	}
	if client.tryAddUpload() {
		t.Fatal("the closed client took another POST")
	}
	if got := conn.closes.Load(); got != 1 {
		t.Fatalf("refusing a POST closed the closed client again: %d closes", got)
	}
}
