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

// h2ProxyDialer dials one TLS address offering only h2 and counts the dials.
type h2ProxyDialer struct {
	address string
	dials   atomic.Int32
}

func (d *h2ProxyDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	d.dials.Add(1)
	var dialer stdnet.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, err
	}
	return xtls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}), nil
}

// Tunnels share the proxy's HTTP/2 connection. A CONNECT that the proxy
// refuses ends its own stream; the tunnel already open on the connection
// keeps working.
func TestHTTP2RefusedConnectKeepsTheOtherTunnel(t *testing.T) {
	release := make(chan struct{})
	var requests atomic.Int32
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var first [3]byte
		if _, err := io.ReadFull(r.Body, first[:]); err != nil {
			return
		}
		if requests.Add(1) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("ok"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	proxy.EnableHTTP2 = true
	proxy.StartTLS()
	defer proxy.Close()

	dialer := &h2ProxyDialer{address: proxy.Listener.Addr().String()}
	client := &Client{parent: &proxyman.Handler{Transport: dialer}}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dest := net.TCPDestination(net.LocalHostIP, 443)

	tunnel, err := client.setUpHTTPTunnel(ctx, dest, "example.com:443", nil, nil, []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	refused, err := client.setUpHTTPTunnel(ctx, dest, "example.net:443", nil, nil, []byte("def"))
	if err == nil {
		_ = refused.Close()
		t.Fatal("the proxy's 403 opened a tunnel")
	}
	if got := dialer.dials.Load(); got != 1 {
		t.Fatalf("the CONNECTs used %d connections, want one shared", got)
	}

	close(release)
	// A read deadline would apply to the shared socket, so the read runs
	// apart and the tunnel's Close ends it on timeout.
	var reply [2]byte
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(tunnel, reply[:])
		read <- err
	}()
	select {
	case err := <-read:
		if err != nil {
			t.Fatalf("the open tunnel ended with the refused CONNECT: %v", err)
		}
	case <-time.After(5 * time.Second):
		_ = tunnel.Close()
		<-read
		t.Fatal("the open tunnel got no data after the refused CONNECT")
	}
	if string(reply[:]) != "ok" {
		t.Fatalf("tunnel read %q, want %q", reply[:], "ok")
	}
}

// closeSignalingSocket reports its first Close on closed.
type closeSignalingSocket struct {
	stdnet.Conn
	once   sync.Once
	closed chan struct{}
}

func (s *closeSignalingSocket) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

// concurrentH2ProxyDialer holds each dial until two are in flight, so two
// tunnels miss the connection cache together and each dials its own.
type concurrentH2ProxyDialer struct {
	address  string
	inFlight atomic.Int32
	both     chan struct{}
	mu       sync.Mutex
	sockets  []*closeSignalingSocket
}

func (d *concurrentH2ProxyDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	if d.inFlight.Add(1) == 2 {
		close(d.both)
	}
	select {
	case <-d.both:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var dialer stdnet.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, err
	}
	socket := &closeSignalingSocket{Conn: conn, closed: make(chan struct{})}
	d.mu.Lock()
	d.sockets = append(d.sockets, socket)
	d.mu.Unlock()
	return xtls.Client(socket, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}), nil
}

// Two tunnels that miss the cache together each dial a connection, and the
// client's Close closes both, not only the one left in the cache.
func TestHTTP2ClientCloseClosesEveryConnectionItDialed(t *testing.T) {
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	proxy.EnableHTTP2 = true
	proxy.StartTLS()
	defer proxy.Close()

	dialer := &concurrentH2ProxyDialer{address: proxy.Listener.Addr().String(), both: make(chan struct{})}
	client := &Client{parent: &proxyman.Handler{Transport: dialer}}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	results := make(chan error, 2)
	for range 2 {
		go func() {
			tunnel, err := client.setUpHTTPTunnel(ctx, net.TCPDestination(net.LocalHostIP, 443), "example.com:443", nil, nil, []byte("xyz"))
			if err == nil {
				err = tunnel.Close()
			}
			results <- err
		}()
	}
	for range 2 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if len(dialer.sockets) != 2 {
		t.Fatalf("the tunnels dialed %d connections, want 2", len(dialer.sockets))
	}
	for _, socket := range dialer.sockets {
		select {
		case <-socket.closed:
		case <-ctx.Done():
			_ = socket.Close()
			t.Fatal("the client's Close left a connection it dialed open")
		}
	}
}
