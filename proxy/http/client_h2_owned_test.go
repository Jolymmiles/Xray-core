package http

import (
	"context"
	"crypto/tls"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// recordingProxyDialer dials one TLS address offering protocols and keeps
// each socket it dialed.
type recordingProxyDialer struct {
	address   string
	protocols []string
	mu        sync.Mutex
	sockets   []*closeSignalingSocket
}

func (d *recordingProxyDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	var dialer stdnet.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, err
	}
	socket := &closeSignalingSocket{Conn: conn, closed: make(chan struct{})}
	d.mu.Lock()
	d.sockets = append(d.sockets, socket)
	d.mu.Unlock()
	return xtls.Client(socket, &tls.Config{InsecureSkipVerify: true, NextProtos: d.protocols}), nil
}

func (d *recordingProxyDialer) dialed() []*closeSignalingSocket {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*closeSignalingSocket(nil), d.sockets...)
}

func (d *recordingProxyDialer) closeAll() {
	for _, socket := range d.dialed() {
		_ = socket.Close()
	}
}

func openTunnel(ctx context.Context, client *Client) (stdnet.Conn, error) {
	return client.setUpHTTPTunnel(ctx, net.TCPDestination(net.LocalHostIP, 443), "example.com:443", nil, nil, []byte("xyz"))
}

// A connection that can take no more streams is replaced in the cache, and
// no new tunnel reaches it. Once its last tunnel ends it closes after the
// idle timeout instead of staying open until the client closes.
func TestHTTP2ReplacedConnectionClosesWhenIdle(t *testing.T) {
	saved := http2IdleConnTimeout
	http2IdleConnTimeout = 100 * time.Millisecond
	defer func() { http2IdleConnTimeout = saved }()

	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	proxy.EnableHTTP2 = true
	proxy.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 1}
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
	second, err := openTunnel(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	sockets := dialer.dialed()
	if len(sockets) != 2 {
		t.Fatalf("two tunnels on a one-stream proxy dialed %d connections, want 2", len(sockets))
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sockets[0].closed:
	case <-ctx.Done():
		t.Fatal("the replaced connection stayed open after its last tunnel ended")
	}
	select {
	case <-sockets[1].closed:
		t.Fatal("the cached connection closed under its open tunnel")
	default:
	}
}

// Close ends a tunnel whose first CONNECT is still waiting for the proxy.
func TestHTTP2ClientCloseEndsAPendingConnect(t *testing.T) {
	entered := make(chan struct{})
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	proxy.EnableHTTP2 = true
	proxy.StartTLS()
	defer proxy.Close()

	dialer := &recordingProxyDialer{address: proxy.Listener.Addr().String(), protocols: []string{"h2"}}
	defer dialer.closeAll()
	client := &Client{parent: &proxyman.Handler{Transport: dialer}}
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
		cancel()
		after := time.NewTimer(5 * time.Second)
		defer after.Stop()
		select {
		case err := <-result:
			t.Fatalf("Close left the pending CONNECT waiting; it ended only with its caller (%v)", err)
		case <-after.C:
			t.Fatal("the pending CONNECT outlived both Close and its caller")
		}
	}
}

// A dial whose TLS handshake settles on a protocol the client does not speak
// closes its socket.
func TestHTTPClientClosesASocketOfAnUnsupportedProtocol(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	server.TLS = &tls.Config{NextProtos: []string{"test-other"}}
	server.StartTLS()
	defer server.Close()

	dialer := &recordingProxyDialer{address: server.Listener.Addr().String(), protocols: []string{"test-other"}}
	defer dialer.closeAll()
	client := &Client{parent: &proxyman.Handler{Transport: dialer}}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tunnel, err := openTunnel(ctx, client)
	if tunnel != nil {
		_ = tunnel.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "unsupported application layer protocol: test-other") {
		t.Fatalf("got %v, want the unsupported protocol error", err)
	}
	sockets := dialer.dialed()
	if len(sockets) != 1 {
		t.Fatalf("dialed %d sockets, want 1", len(sockets))
	}
	select {
	case <-sockets[0].closed:
	default:
		t.Fatal("the socket stayed open after its protocol was refused")
	}
}

// The last tunnel can end before pruning (stop its timer) or afterwards
// (do not start another timer on a connection the client no longer owns).
func TestHTTP2PruningStopsIdleClose(t *testing.T) {
	for _, order := range []string{"idle-first", "peer-first"} {
		t.Run(order, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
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
			dialer := &recordingProxyDialer{address: proxy.Listener.Addr().String(), protocols: []string{"h2"}}
			defer dialer.closeAll()
			client := &Client{parent: &proxyman.Handler{Transport: dialer}}
			defer client.Close()
			first, err := openTunnel(ctx, client)
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			old := client.cachedH2
			if order == "idle-first" {
				if err := first.Close(); err != nil {
					t.Fatal(err)
				}
			}
			proxy.CloseClientConnections()
			select {
			case <-dialer.dialed()[0].closed:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if !old.h2Conn.State().Closed {
				t.Fatal("peer close did not reach the client")
			}
			second, err := openTunnel(ctx, client)
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			if len(client.ownedH2) != 1 || client.cachedH2 == old {
				t.Fatal("closed connection was not pruned")
			}
			if order == "peer-first" {
				if err := first.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
			client.cachedH2Mu.Lock()
			defer client.cachedH2Mu.Unlock()
			if old.idle != nil && old.idle.Stop() {
				t.Fatalf("active %v timer after pruning and shutdown", http2IdleConnTimeout)
			}
		})
	}
}
