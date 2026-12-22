package http

import (
	"context"
	"crypto/tls"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
	"google.golang.org/grpc/test/bufconn"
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

// Process returns the first payload to a pool once the tunnel is set up or
// has failed, so nothing may read it any more by then. Only the race
// detector sees the HTTP/2 body writer of a canceled CONNECT still copying
// it.
func TestHTTP2CanceledConnectLeavesTheFirstPayloadAlone(t *testing.T) {
	const frame = 512 << 10
	arrived := make(chan struct{}, 1)
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	proxy.EnableHTTP2 = true
	// Large frames make each copy of the payload long.
	proxy.Config.HTTP2 = &http.HTTP2Config{MaxReadFrameSize: frame, MaxReceiveBufferPerStream: 8 * frame, MaxReceiveBufferPerConnection: 8 * frame}
	proxy.StartTLS()
	defer proxy.Close()
	defer proxy.CloseClientConnections()

	client := &Client{parent: &proxyman.Handler{Transport: &h2ProxyDialer{address: proxy.Listener.Addr().String()}}}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	payload := make([]byte, 4*frame)
	reused := make([]byte, len(payload))
	for range 100 {
		caller, cancelCaller := context.WithCancel(ctx)
		go func() {
			defer cancelCaller()
			select {
			case <-arrived:
			case <-ctx.Done():
			}
		}()
		if _, err := client.setUpHTTPTunnel(caller, net.TCPDestination(net.LocalHostIP, 443), "example.com:443", nil, nil, payload); err == nil {
			t.Fatal("the CONNECT succeeded without an answer")
		}
		copy(payload, reused) // the race detector does not see clear
	}
	if err := ctx.Err(); err != nil {
		t.Fatal(err)
	}
}

// memoryH2ProxyDialer dials an HTTP/2 proxy over memory, for synctest.
type memoryH2ProxyDialer struct {
	certificate tls.Certificate
	handler     http.HandlerFunc
}

func (d *memoryH2ProxyDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	listener := bufconn.Listen(1 << 20)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{d.certificate}, NextProtos: []string{"h2"}})
		if err := server.Handshake(); err != nil {
			return
		}
		// The protocol's initial values, so that it makes no difference
		// whether the CONNECT goes out before the server's SETTINGS arrive.
		(&http2.Server{MaxReadFrameSize: 16 << 10, MaxUploadBufferPerStream: 65535}).ServeConn(server, &http2.ServeConnOpts{Handler: d.handler})
	}()
	conn, err := listener.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	return xtls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}), nil
}

// A proxy may read nothing of the payload that comes with a CONNECT, also
// when it accepts the CONNECT. The HTTP/2 body writer then waits for a window
// that never opens, and the setup ends once its caller gives up.
func TestHTTP2ConnectEndsWithItsCallerWhenTheProxyTakesNoPayload(t *testing.T) {
	certificate := httptest.NewTLSServer(nil)
	defer certificate.Close()
	for name, answer := range map[string]func(http.ResponseWriter){
		"no answer": func(http.ResponseWriter) {},
		"accepted": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &Client{parent: &proxyman.Handler{Transport: &memoryH2ProxyDialer{
					certificate: certificate.TLS.Certificates[0],
					handler: func(w http.ResponseWriter, r *http.Request) {
						answer(w)
						<-r.Context().Done()
					},
				}}}
				defer client.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					_, err := client.setUpHTTPTunnel(ctx, net.TCPDestination(net.LocalHostIP, 443), "example.com:443", nil, nil, make([]byte, 128<<10))
					done <- err
				}()
				synctest.Wait()
				select {
				case err := <-done:
					t.Fatalf("the setup ended before its caller gave up: %v", err)
				default:
				}
				cancel()
				synctest.Wait()
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("the setup succeeded with a payload that the proxy never took")
					}
				default:
					t.Fatal("the setup outlives its caller")
				}
			})
		})
	}
}

// A proxy that refuses a CONNECT need not read the payload that came with it.
// The setup ends with the proxy's answer then, without waiting for the
// HTTP/2 body writer, which stops by itself for an answer from 300 on only.
func TestHTTP2RefusedConnectReportsTheAnswerOfTheProxy(t *testing.T) {
	certificate := httptest.NewTLSServer(nil)
	defer certificate.Close()
	for _, status := range []int{http.StatusNoContent, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &Client{parent: &proxyman.Handler{Transport: &memoryH2ProxyDialer{
					certificate: certificate.TLS.Certificates[0],
					handler: func(w http.ResponseWriter, r *http.Request) {
						w.WriteHeader(status)
						w.(http.Flusher).Flush()
						<-r.Context().Done()
					},
				}}}
				defer client.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					_, err := client.setUpHTTPTunnel(ctx, net.TCPDestination(net.LocalHostIP, 443), "example.com:443", nil, nil, make([]byte, 128<<10))
					done <- err
				}()
				synctest.Wait()
				select {
				case err := <-done:
					if err == nil || !strings.Contains(err.Error(), strconv.Itoa(status)) {
						t.Fatalf("the setup returned %v, want the proxy's status %d", err, status)
					}
				default:
					t.Fatal("the setup still waits after the proxy refused it")
				}
			})
		})
	}
}
