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

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// A POST that ends before FillPacketRequest takes its payload must still
// release it: the payload is the session's pooled data.
func TestPostPacketReleasesAPayloadItDoesNotSend(t *testing.T) {
	t.Run("browser bad URL", func(t *testing.T) {
		client := &BrowserDialerClient{transportConfig: &Config{}}
		payload := buf.NewWithSize(64)
		if _, err := payload.Write([]byte("payload")); err != nil {
			t.Fatal(err)
		}
		if err := client.PostPacket(t.Context(), "http://example.test/\x7f", "session", "1", buf.MultiBuffer{payload}); err == nil {
			t.Fatal("the post succeeded")
		}
		if payload.Cap() != 0 {
			t.Fatal("the post failed without releasing its payload")
		}
	})
	for _, tt := range []struct {
		name   string
		h1     bool
		url    string
		closed bool
	}{
		{name: "HTTP/1.1 after Close", h1: true, url: "http://example.test/", closed: true},
		{name: "HTTP/1.1 bad URL", h1: true, url: "http://example.test/\x7f"},
		{name: "HTTP/2 bad URL", url: "http://example.test/\x7f"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := &DefaultDialerClient{
				ctx:             ctx,
				cancel:          cancel,
				client:          new(http.Client),
				transportConfig: &Config{},
				uploadRawPool:   new(sync.Pool),
				dialUploadConn: func(context.Context) (net.Conn, error) {
					t.Error("the post dialed a socket")
					return nil, net.ErrClosed
				},
			}
			if !tt.h1 {
				client.dialUploadConn = nil
			}
			if tt.closed {
				if err := client.Close(); err != nil {
					t.Fatal(err)
				}
			}
			// Release clears a NewWithSize buffer's own header.
			payload := buf.NewWithSize(64)
			if _, err := payload.Write([]byte("payload")); err != nil {
				t.Fatal(err)
			}
			if err := client.PostPacket(t.Context(), tt.url, "session", "1", buf.MultiBuffer{payload}); err == nil {
				t.Fatal("the post succeeded")
			}
			if payload.Cap() != 0 {
				t.Fatal("the post failed without releasing its payload")
			}
		})
	}
}

// countingCloseConn counts the Close calls that reach the socket.
type countingCloseConn struct {
	net.Conn
	closes atomic.Int32
	closed chan struct{}
}

func (c *countingCloseConn) Close() error {
	if c.closes.Add(1) == 1 {
		close(c.closed)
	}
	return c.Conn.Close()
}

// Closing the client and the cleanup of the socket's dropped wrapper both
// close a pooled upload socket; the socket must see one Close.
func TestHTTP11UploadSocketClosesOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	local, peer := net.Pipe()
	defer peer.Close()
	socket := &countingCloseConn{Conn: local, closed: make(chan struct{})}
	client := &DefaultDialerClient{
		ctx:            ctx,
		cancel:         cancel,
		uploadRawPool:  new(sync.Pool),
		dialUploadConn: func(context.Context) (net.Conn, error) { return socket, nil },
	}
	conn, err := client.dialPooledUploadConn(t.Context(), client.dialUploadConn)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	select {
	case <-socket.closed:
	case <-wait.C:
		t.Fatal("closing the client left its upload socket open")
	}
	// The cleanup of the dropped wrapper closes the pooled socket so.
	_ = conn.Close()
	if n := socket.closes.Load(); n != 1 {
		t.Fatalf("the socket was closed %d times, want 1", n)
	}
}

// closeSignalingXmuxConn reports its first Close and counts them all.
type closeSignalingXmuxConn struct {
	closes atomic.Int32
	closed chan struct{}
}

func (c *closeSignalingXmuxConn) IsClosed() bool { return c.closes.Load() > 0 }

func (c *closeSignalingXmuxConn) Close() error {
	if c.closes.Add(1) == 1 {
		close(c.closed)
	}
	return nil
}

// A retired client stays open for the POSTs in flight on it, but only for
// xmuxRetiredUploadTimeout: a peer that withholds their responses must not
// keep a connection per rotation open.
func TestXMUXRetiredClientClosesWhenItsUploadsOutlastTheDrain(t *testing.T) {
	saved := xmuxRetiredUploadTimeout
	xmuxRetiredUploadTimeout = 50 * time.Millisecond
	defer func() { xmuxRetiredUploadTimeout = saved }()
	conn := &closeSignalingXmuxConn{closed: make(chan struct{})}
	manager := NewXmuxManager(&XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 1, To: 1}}, func() XmuxConn { return conn })
	client := manager.GetXmuxClient(t.Context())
	if !client.tryAddUpload() {
		t.Fatal("a new client refused a POST")
	}
	client.LeftRequests.Store(0)
	if next := manager.GetXmuxClient(t.Context()); next == client {
		t.Fatal("XMUX kept a client without requests left")
	}
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	select {
	case <-conn.closed:
	case <-wait.C:
		t.Fatal("a retired client stayed open past the drain for a POST that never ends")
	}
	client.doneUpload()
	if n := conn.closes.Load(); n != 1 {
		t.Fatalf("the retired client closed %d times, want 1", n)
	}
}

// The drain ends the wait for POSTs, not the dials running on the client.
func TestXMUXDrainKeepsARetiredClientWithARunningDial(t *testing.T) {
	conn := &closeSignalingXmuxConn{closed: make(chan struct{})}
	manager := NewXmuxManager(&XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 1, To: 1}}, func() XmuxConn { return conn })
	client := manager.GetXmuxClient(t.Context())
	client.AddRunning()
	if !client.tryAddUpload() {
		t.Fatal("a new client refused a POST")
	}
	client.LeftRequests.Store(0)
	manager.GetXmuxClient(t.Context())
	client.expireUploads()
	if n := conn.closes.Load(); n != 0 {
		t.Fatalf("the drain closed a client with a running dial %d times", n)
	}
	client.DoneRunning()
	if n := conn.closes.Load(); n != 1 {
		t.Fatalf("the client closed %d times after its last dial, want 1", n)
	}
}

// Closing the dialer ends the POSTs of the clients XMUX retired: they are
// out of the manager, and a peer may hold their responses.
func TestXMUXDialerCloseEndsUploadsOfARetiredClient(t *testing.T) {
	const posts = 3
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	held, ended := make(chan struct{}, posts), make(chan struct{}, posts)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		} else {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				return
			}
			held <- struct{}{}
			defer func() { ended <- struct{}{} }()
		}
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	defer server.CloseClientConnections()
	defer cancel()

	pin := sha256.Sum256(server.Certificate().Raw)
	config := &Config{Mode: "packet-up", Host: server.Listener.Addr().String(), Xmux: &XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 1, To: 1}}}
	settings := &internet.MemoryStreamConfig{
		ProtocolSettings: config,
		SecuritySettings: &xtls.Config{NextProtocol: []string{"h2"}, PinnedPeerCertSha256: [][]byte{pin[:]}},
	}
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port))
	transport, err := NewDialer(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	d := transport.(*dialer)
	defer d.Close()
	conn, err := d.Dial(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for range posts {
		if _, err := conn.Write([]byte("held")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-held:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	// Within the server's hold, which ends with ctx.
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	for i := range posts {
		select {
		case <-ended:
		case <-wait.C:
			t.Fatalf("closing the dialer left %d of %d held POSTs open", posts-i, posts)
		}
	}
}

// A dial that the client's close overtakes registers its socket on a
// context already done, whose callback closes the socket at once: the
// callback must not reach the part of the wrapper set up after it.
//
// Only the race detector sees a callback that reads release: the read
// almost always comes after the assignment. Under -race such a callback
// fails every test process, the first run of a -count included, since a
// racing pair is reported once per process. Without -race the test pins
// only that the socket closes once.
func TestHTTP11UploadSocketOfADialOvertakenByCloseClosesOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	local, peer := net.Pipe()
	defer peer.Close()
	defer local.Close()
	socket := &countingCloseConn{Conn: local, closed: make(chan struct{})}
	client := &DefaultDialerClient{
		ctx:    ctx,
		cancel: cancel,
		dialUploadConn: func(inner context.Context) (net.Conn, error) {
			cancel()
			select {
			case <-inner.Done():
				return socket, nil
			case <-time.After(5 * time.Second):
				return nil, context.DeadlineExceeded
			}
		},
	}
	conn, err := client.dialPooledUploadConn(t.Context(), client.dialUploadConn)
	if err != nil {
		t.Fatal(err)
	}
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	select {
	case <-socket.closed:
	case <-wait.C:
		t.Fatal("the closed client left the socket of its last dial open")
	}
	_ = conn.Close()
	if n := socket.closes.Load(); n != 1 {
		t.Fatalf("the socket was closed %d times, want 1", n)
	}
}

// When the drain expires, the client ends the POSTs left and then closes
// the HTTP/2 connections they leave idle, not when net/http's idle timeout
// (300 s) does.
func TestXMUXDrainClosesTheRetiredConnections(t *testing.T) {
	saved := xmuxRetiredUploadTimeout
	xmuxRetiredUploadTimeout = 200 * time.Millisecond
	defer func() { xmuxRetiredUploadTimeout = saved }()
	const posts = 3
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	held := make(chan string, posts)
	closed := make(chan string, 2*posts+2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		} else {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				return
			}
			held <- r.RemoteAddr
		}
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- conn.RemoteAddr().String()
		}
	}
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	defer server.CloseClientConnections()
	defer cancel()

	pin := sha256.Sum256(server.Certificate().Raw)
	config := &Config{Mode: "packet-up", Host: server.Listener.Addr().String(), Xmux: &XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 1, To: 1}}}
	settings := &internet.MemoryStreamConfig{
		ProtocolSettings: config,
		SecuritySettings: &xtls.Config{NextProtocol: []string{"h2"}, PinnedPeerCertSha256: [][]byte{pin[:]}},
	}
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port))
	transport, err := NewDialer(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	d := transport.(*dialer)
	defer d.Close()
	conn, err := d.Dial(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Each POST retires the client of the one before; the last stays.
	retired := make(map[string]bool)
	for i := range posts {
		if _, err := conn.Write([]byte("held")); err != nil {
			t.Fatal(err)
		}
		select {
		case addr := <-held:
			if i < posts-1 {
				retired[addr] = true
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	for len(retired) > 0 {
		select {
		case addr := <-closed:
			delete(retired, addr)
		case <-wait.C:
			t.Fatalf("%d retired connections stayed open past the drain", len(retired))
		}
	}
}

// The last POST can close a client between retirement counting it and
// retirement starting the drain timer; the timer must not then hold the
// closed client until it fires.
func TestXMUXDrainTimerStopsOnAClosedClient(t *testing.T) {
	conn := &closeSignalingXmuxConn{closed: make(chan struct{})}
	manager := NewXmuxManager(&XmuxConfig{}, func() XmuxConn { return conn })
	client := manager.GetXmuxClient(t.Context())
	if !client.tryAddUpload() {
		t.Fatal("a new client refused a POST")
	}
	client.NotUsed.Store(true)
	client.close()
	client.retire()
	if timer := client.drainTimer.Load(); timer != nil && timer.Stop() {
		t.Fatal("the drain timer of a closed client was still running")
	}
	if n := conn.closes.Load(); n != 1 {
		t.Fatalf("the client closed %d times, want 1", n)
	}
}
