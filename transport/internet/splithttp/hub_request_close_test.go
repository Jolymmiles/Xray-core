package splithttp

import (
	"bufio"
	"bytes"
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/testing/servers/udp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The worker serves a connection inline, so addConn returns only once the
// session is over. A GET that ends while addConn still runs must close the
// connection itself, or a read of the upload queue waits forever.
func TestSplitHTTPGetClosesConnWhenRequestContextEnds(t *testing.T) {
	config := &Config{Path: "/sh", XPaddingBytes: &RangeConfig{From: 1, To: 1}}
	readErr := make(chan error, 1)
	reading := make(chan struct{})
	handler := &requestHandler{
		config:    config,
		path:      config.GetNormalizedPath(),
		sessionMu: new(sync.Mutex),
		ln: &Listener{
			ctx:    context.Background(),
			config: config,
			addConn: func(_ context.Context, conn stat.Connection) {
				close(reading)
				// Reads as mux.ServerWorker.run does: blocks until a read fails.
				_, err := conn.Read(make([]byte, 2))
				readErr <- err
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "https://example.com/sh/session-1?x_padding=X", nil).WithContext(ctx)

	served := make(chan struct{})
	go func() {
		handler.ServeHTTP(httptest.NewRecorder(), request)
		close(served)
	}()

	select {
	case <-reading:
	case <-time.After(2 * time.Second):
		t.Fatal("addConn was not called for the GET request")
	}
	select {
	case err := <-readErr:
		t.Fatalf("Read returned before the GET request ended: %v", err)
	case <-served:
		t.Fatal("ServeHTTP returned before the GET request ended")
	case <-time.After(100 * time.Millisecond):
	}
	// The client, or a proxy in front of the server, ends the GET.
	cancel()

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Read returned nil error after the GET request ended")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read on the upload queue is still blocked after the GET request ended")
	}
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeHTTP did not return after the GET request ended")
	}
	if _, ok := handler.sessions.Load("session-1"); ok {
		t.Fatal("session was not removed after the GET request ended")
	}
}

func streamOneSettings(alpn, h2Params string) (*internet.MemoryStreamConfig, net.Port) {
	certificate, certificateHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	port := tcp.PickPort()
	if alpn == "h3" {
		port = udp.PickPort()
	}
	return &internet.MemoryStreamConfig{
		ProtocolName:     "xhttp",
		ProtocolSettings: &Config{Path: "/sh", Mode: "stream-one", H2Params: []byte(h2Params)},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{
			ServerName:           "localhost",
			Certificate:          []*tls.Certificate{tls.ParseCertificate(certificate)},
			PinnedPeerCertSha256: [][]byte{certificateHash[:]},
			NextProtocol:         []string{alpn},
		},
	}, port
}

// A stream-one connection reads the body of the request it answers, which
// lasts until the client ends it. Close must wake a read that waits for the
// client: a SMUX server, for one, returns only after its reader has, and the
// request only after the server (docs/FORK.md). A read that begins after Close
// must not wait either.
func TestStreamOneCloseEndsAReadThatWaitsForTheClient(t *testing.T) {
	for _, alpn := range []string{"http/1.1", "h2", "h3"} {
		t.Run(alpn, func(t *testing.T) {
			settings, port := streamOneSettings(alpn, "")
			accepted := make(chan stat.Connection, 1)
			reads := make(chan error, 1)
			listener, err := ListenXH(context.Background(), net.LocalHostIP, port, settings, func(_ context.Context, conn stat.Connection) {
				accepted <- conn
				for {
					_, err := conn.Read(make([]byte, 1))
					reads <- err
					if err != nil {
						return
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			awaitRead := func() error {
				t.Helper()
				select {
				case err := <-reads:
					return err
				case <-time.After(5 * time.Second):
					t.Fatal("the server's read is still blocked")
					return nil
				}
			}

			dialer, err := NewDialer(context.Background(), settings)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = common.Close(dialer) })
			client, err := dialer.Dial(context.Background(), net.TCPDestination(net.LocalHostIP, port))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			if _, err := client.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if err := awaitRead(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-reads:
				t.Fatalf("the server's read ended before Close: %v", err)
			case <-time.After(50 * time.Millisecond):
			}

			if err := (<-accepted).Close(); err != nil {
				t.Fatal(err)
			}
			if err := awaitRead(); err == nil {
				t.Fatal("the server's read succeeded after Close")
			}
			// A clean end of the response, not a reset.
			if _, err := client.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("the client read %v, want io.EOF", err)
			}
		})
	}
}

func TestStreamOneReadAfterCloseEnds(t *testing.T) {
	for _, alpn := range []string{"http/1.1", "h2", "h3"} {
		t.Run(alpn, func(t *testing.T) {
			settings, port := streamOneSettings(alpn, "")
			reads := make(chan error, 1)
			listener, err := ListenXH(context.Background(), net.LocalHostIP, port, settings, func(_ context.Context, conn stat.Connection) {
				_, _ = conn.Read(make([]byte, 1))
				_ = conn.Close()
				time.Sleep(100 * time.Millisecond) // for a server that ends the request already
				_, err := conn.Read(make([]byte, 1))
				reads <- err
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			dialer, err := NewDialer(context.Background(), settings)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = common.Close(dialer) })
			client, err := dialer.Dial(context.Background(), net.TCPDestination(net.LocalHostIP, port))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			if _, err := client.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-reads:
				if err == nil {
					t.Fatal("a read after Close succeeded")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a read after Close waits for the client")
			}
			if _, err := client.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("the client read %v, want io.EOF", err)
			}
		})
	}
}

// ServeHTTP returns only after the connection's handler, also when the client
// has reset the request: the HTTP server counts its streams, and recovers a
// panic, by that call.
func TestStreamOneHoldsItsRequestUntilTheHandlerReturns(t *testing.T) {
	serve := func(ctx context.Context, addConn func(context.Context, stat.Connection)) {
		config := &Config{Path: "/sh", Mode: "stream-one", XPaddingBytes: &RangeConfig{From: 1, To: 1}}
		handler := &requestHandler{
			config:    config,
			path:      config.GetNormalizedPath(),
			sessionMu: new(sync.Mutex),
			ln:        &Listener{ctx: context.Background(), config: config, addConn: addConn},
		}
		request := httptest.NewRequest(http.MethodPost, "https://example.com/sh/?x_padding=X", http.NoBody).WithContext(ctx)
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	t.Run("reset", func(t *testing.T) {
		ctx, reset := context.WithCancel(context.Background())
		handling, release, served := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(served)
			serve(ctx, func(context.Context, stat.Connection) {
				close(handling)
				<-release
			})
		}()
		<-handling
		reset()
		select {
		case <-served:
			t.Error("ServeHTTP returned while the handler runs")
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		<-served
	})
	t.Run("panic", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Error("the handler's panic did not reach the HTTP server")
			}
		}()
		serve(context.Background(), func(context.Context, stat.Connection) { panic("in the handler") })
	})
}

// A client that opens stream-one requests and resets them at once gets no more
// handlers than streams, and its connection is closed when it goes on, as for
// any HTTP/2 server of Go (CVE-2023-44487).
func TestStreamOneRapidResetStaysWithinTheStreamLimit(t *testing.T) {
	const limit = 4
	settings, port := streamOneSettings("h2", `{"MaxConcurrentStreams":4}`)
	release := make(chan struct{})
	var running, most atomic.Int32
	listener, err := ListenXH(context.Background(), net.LocalHostIP, port, settings, func(context.Context, stat.Connection) {
		for now := running.Add(1); ; {
			if before := most.Load(); now <= before || most.CompareAndSwap(before, now) {
				break
			}
		}
		<-release
		running.Add(-1)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	t.Cleanup(func() { close(release) })

	conn, err := gotls.Dial("tcp", listener.Addr().String(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	framer := http2.NewFramer(conn, conn)
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	if err := framer.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	goAway := make(chan http2.ErrCode, 1)
	go func() {
		defer close(goAway)
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			if frame, ok := frame.(*http2.GoAwayFrame); ok {
				goAway <- frame.ErrCode
				return
			}
		}
	}()
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for _, field := range [][2]string{
		{":method", "POST"},
		{":scheme", "https"},
		{":authority", "localhost"},
		{":path", "/sh/?x_padding=" + strings.Repeat("X", 120)},
	} {
		if err := encoder.WriteField(hpack.HeaderField{Name: field[0], Value: field[1]}); err != nil {
			t.Fatal(err)
		}
	}
	for stream := uint32(1); stream < 400; stream += 2 {
		err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: block.Bytes(), EndHeaders: true})
		if err == nil {
			err = framer.WriteRSTStream(stream, http2.ErrCodeCancel)
		}
		if err != nil {
			break // the server closed the connection
		}
	}
	if code, ok := <-goAway; !ok || code != http2.ErrCodeEnhanceYourCalm {
		t.Errorf("the server ended the connection with %v (GOAWAY: %t), want ENHANCE_YOUR_CALM", code, ok)
	}
	if got := most.Load(); got == 0 || got > limit {
		t.Errorf("%d handlers ran at once, want 1 to %d", got, limit)
	}
}

// Over HTTP/1.1 the deadline that wakes the read is the connection's. If the
// body ends at that moment, net/http already waits for the next request there:
// it cancels the context of every later request on the connection and still
// takes them, also those of a reverse proxy's other clients. So the connection
// ends with the response, whose end the client still gets.
func TestWokenHTTP1ConnectionCarriesNoOtherRequest(t *testing.T) {
	var served atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			served.Add(1)
			return
		}
		conn := &httpServerConn{Instance: done.New(), body: r.Body, ResponseWriter: w, wakes: true}
		defer conn.endHTTP1(true)
		_, _ = io.Copy(io.Discard, conn)
		_, _ = conn.Write([]byte("response"))
		conn.reading.Store(true) // as if Close met the read that found the end
		_ = conn.Close()
		<-r.Context().Done()
	}))
	defer server.Close()
	// The test writes the next request to the same connection itself: an HTTP
	// client that has not seen the connection end may reuse it as well, and
	// then rightly fails the request.
	for range 3 {
		conn, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody"); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		if body, err := io.ReadAll(response.Body); err != nil || string(body) != "response" {
			t.Fatalf("the client read %q, %v, want the whole response", body, err)
		}
		// The write may meet the closed connection already.
		_, _ = io.WriteString(conn, "POST /next HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
		if response, err := http.ReadResponse(reader, nil); err == nil {
			t.Fatalf("a later request on the connection got %s, want the connection's end", response.Status)
		} else if !errors.Is(err, io.ErrUnexpectedEOF) {
			// A reset would mean that the server took the request in first.
			t.Fatalf("the connection ended with %v, want its end right after the response", err)
		}
	}
	if got := served.Load(); got != 0 {
		t.Fatalf("%d later requests on the connection were served, want none", got)
	}
}

type deadlineRecorder struct {
	http.ResponseWriter
	deadlines int
}

func (r *deadlineRecorder) SetReadDeadline(time.Time) error { r.deadlines++; return nil }

// Close leaves the deadline alone when no read waits for this request's body:
// the connection can carry the next request then.
func TestCloseSetsNoDeadlineWithoutAWaitingRead(t *testing.T) {
	for name, body := range map[string]io.Reader{"no body": http.NoBody, "a body that ended": strings.NewReader("x"), "a body not read": nil} {
		t.Run(name, func(t *testing.T) {
			writer := &deadlineRecorder{ResponseWriter: httptest.NewRecorder()}
			conn := &httpServerConn{Instance: done.New(), body: body, ResponseWriter: writer, wakes: true}
			if body != nil {
				_, _ = io.Copy(io.Discard, conn)
			}
			_ = conn.Close()
			if writer.deadlines != 0 {
				t.Fatal("Close set the connection's read deadline")
			}
		})
	}
}
