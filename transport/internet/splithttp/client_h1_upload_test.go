package splithttp

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// registrationCountingContext counts the AfterFunc registrations made on it
// that are still in place. context.AfterFunc calls its AfterFunc method once
// Value hides the cancelCtx it would otherwise register with directly.
type registrationCountingContext struct {
	context.Context
	registered atomic.Int32
}

func (*registrationCountingContext) Value(any) any { return nil }

func (c *registrationCountingContext) AfterFunc(f func()) func() bool {
	c.registered.Add(1)
	stop := context.AfterFunc(c.Context, f)
	return func() bool {
		if stop() {
			c.registered.Add(-1)
			return true
		}
		return false
	}
}

// closeSignalingConn reports its first Close on closed.
type closeSignalingConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeSignalingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// HTTP/1.1 packet uploads reuse pooled sockets. The client's lifetime is
// registered once per socket, not once per post, and closing the client
// closes its sockets.
func TestHTTP11UploadSocketsLiveWithTheClient(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	parent := &registrationCountingContext{Context: ctx}
	var mu sync.Mutex
	var sockets []*closeSignalingConn
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, socket := range sockets {
			_ = socket.Close()
		}
	}()
	client := &DefaultDialerClient{
		ctx:             parent,
		cancel:          cancel,
		client:          new(http.Client),
		transportConfig: &Config{},
		uploadRawPool:   new(sync.Pool),
		dialUploadConn: func(context.Context) (net.Conn, error) {
			local, server := net.Pipe()
			if err := local.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return nil, err
			}
			go func() {
				defer server.Close()
				reader := bufio.NewReader(server)
				for {
					req, err := http.ReadRequest(reader)
					if err != nil {
						return
					}
					if err := req.Body.Close(); err != nil {
						return
					}
					if _, err := io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
						return
					}
				}
			}()
			socket := &closeSignalingConn{Conn: local, closed: make(chan struct{})}
			mu.Lock()
			sockets = append(sockets, socket)
			mu.Unlock()
			return socket, nil
		},
	}

	for range 16 {
		if err := client.PostPacket(t.Context(), "http://example.test/", "session", "1", buf.MultiBuffer{buf.FromBytes([]byte("x"))}); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	dialed := len(sockets)
	mu.Unlock()
	if got := parent.registered.Load(); got > int32(dialed) {
		t.Fatalf("16 posts left %d registrations on the client for %d sockets", got, dialed)
	}

	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	// The client's context closes its sockets from AfterFunc goroutines.
	mu.Lock()
	defer mu.Unlock()
	deadline := time.After(5 * time.Second)
	for _, socket := range sockets {
		select {
		case <-socket.closed:
		case <-deadline:
			t.Fatal("an upload socket stayed open after the client closed")
		}
	}
}

// pipeUploadDialer dials drained in-memory upload sockets and keeps them.
type pipeUploadDialer struct {
	mu      sync.Mutex
	sockets []*closeSignalingConn
}

func (d *pipeUploadDialer) dial(context.Context) (net.Conn, error) {
	local, server := net.Pipe()
	if err := local.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, err
	}
	go func() {
		defer server.Close()
		_, _ = io.Copy(io.Discard, server)
	}()
	socket := &closeSignalingConn{Conn: local, closed: make(chan struct{})}
	d.mu.Lock()
	d.sockets = append(d.sockets, socket)
	d.mu.Unlock()
	return socket, nil
}

func (d *pipeUploadDialer) dialed() []*closeSignalingConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*closeSignalingConn(nil), d.sockets...)
}

func (d *pipeUploadDialer) closeAll() {
	for _, socket := range d.dialed() {
		_ = socket.Close()
	}
}

// sync.Pool drops an idle socket at a GC without closing it. The socket,
// held by its registration on the client, must close once the pool lets it
// go, and give up the registration, not stay open until the client ends.
func TestHTTP11UploadSocketDroppedByThePoolCloses(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	parent := &registrationCountingContext{Context: ctx}
	dialer := new(pipeUploadDialer)
	defer dialer.closeAll()
	client := &DefaultDialerClient{
		ctx:             parent,
		cancel:          cancel,
		client:          new(http.Client),
		transportConfig: &Config{},
		uploadRawPool:   new(sync.Pool),
		dialUploadConn:  dialer.dial,
	}
	for range 8 {
		if err := client.PostPacket(t.Context(), "http://example.test/", "session", "1", buf.MultiBuffer{buf.FromBytes([]byte("x"))}); err != nil {
			t.Fatal(err)
		}
		// Two collections empty the pool: one moves its items to the
		// victim cache, the next drops them.
		runtime.GC()
		runtime.GC()
	}
	// The test owns whatever the pool still holds.
	if pooled, ok := client.uploadRawPool.Get().(*H1Conn); ok {
		_ = pooled.Close()
	}

	deadline := time.Now().Add(10 * time.Second)
	for i, socket := range dialer.dialed() {
		for {
			wait := time.NewTimer(10 * time.Millisecond)
			select {
			case <-socket.closed:
			case <-wait.C:
				if time.Now().After(deadline) {
					t.Fatalf("socket %d of %d stayed open after the pool dropped it (%d registrations left)", i+1, len(dialer.dialed()), parent.registered.Load())
				}
				runtime.GC()
				continue
			}
			wait.Stop()
			break
		}
	}
	for parent.registered.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d registrations stayed on the client after its sockets closed", parent.registered.Load())
		}
		runtime.Gosched()
	}
}

// A post that starts after Close returned must fail rather than reach the
// server on a pooled socket that the client's context closes asynchronously.
func TestHTTP11UploadAfterCloseFails(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// A TCP write returns before the peer reads, unlike net.Pipe's, so the
	// post can finish before the context closes the socket.
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			peer, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer peer.Close()
				_, _ = io.Copy(io.Discard, peer)
			}()
		}
	}()
	var dials atomic.Int32
	client := &DefaultDialerClient{
		ctx:             ctx,
		cancel:          cancel,
		client:          new(http.Client),
		transportConfig: &Config{},
		uploadRawPool:   new(sync.Pool),
		dialUploadConn: func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", listener.Addr().String())
		},
	}
	defer client.Close()
	post := func() error {
		return client.PostPacket(t.Context(), "http://example.test/", "session", "1", buf.MultiBuffer{buf.FromBytes([]byte("x"))})
	}
	if err := post(); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := post(); err == nil {
		t.Fatalf("a post after Close succeeded (%d sockets dialed)", dials.Load())
	}
}
