package grpc

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	stdnet "net"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// serveRaw starts a server whose connections go to handler, and returns a
// function that sends it a request over cleartext HTTP/2. The client takes
// 64 KiB of a response that is not read.
func serveRaw(t *testing.T, handler internet.ConnHandler) func(method, path, contentType string) *http.Response {
	t.Helper()
	listener, err := Listen(t.Context(), net.LocalHostIP, tcp.PickPort(), &internet.MemoryStreamConfig{
		ProtocolName: "grpc", ProtocolSettings: &Config{ServiceName: "service"}, FinalMask: internet.NewFinalMask(nil, nil, nil),
	}, handler)
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: protocols, HTTP2: &http.HTTP2Config{MaxReceiveBufferPerStream: 64 << 10}}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		_ = listener.Close()
	})
	return func(method, path, contentType string) *http.Response {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		t.Cleanup(cancel)
		req, err := http.NewRequestWithContext(ctx, method, "http://"+listener.Addr().String()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
}

// A connection that ends while its client takes no more data, as that of a
// removed user can, kept its stream and its buffers for as long as the client
// kept the HTTP/2 connection.
func TestServerCloseEndsAWriteThatWaitsForTheClient(t *testing.T) {
	defer func(d time.Duration) { closeTimeout = d }(closeTimeout)
	closeTimeout = 100 * time.Millisecond
	type session struct {
		ctx  context.Context
		conn stat.Connection
	}
	sessions := make(chan session, 1)
	request := serveRaw(t, func(ctx context.Context, conn stat.Connection) {
		go conn.Write(make([]byte, 1<<20))
		sessions <- session{ctx, conn}
		<-ctx.Done()
	})
	resp := request(http.MethodPost, "/service/Tun", "application/grpc")
	if _, err := io.ReadFull(resp.Body, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	s := <-sessions
	if err := s.conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the stream of a closed connection goes on")
	}
}

// A client that takes the rest slowly but without a pause gets all of it, also
// when that lasts longer than closeTimeout.
func TestServerCloseLetsASlowClientFinish(t *testing.T) {
	defer func(d time.Duration) { closeTimeout = d }(closeTimeout)
	closeTimeout = 1600 * time.Millisecond // some 85 KiB at the pace of the client below
	const size = 256 << 10
	closed := make(chan struct{})
	request := serveRaw(t, func(_ context.Context, conn stat.Connection) {
		for range size / 8192 {
			if _, err := conn.Write(make([]byte, 8192)); err != nil {
				t.Error(err)
			}
		}
		_ = conn.Close()
		close(closed)
	})
	resp := request(http.MethodPost, "/service/Tun", "application/grpc")
	got, part := 0, make([]byte, 8192)
	for {
		select {
		case <-closed:
			time.Sleep(150 * time.Millisecond) // the pace once the server has closed
		case <-time.After(20 * time.Millisecond):
		}
		n, err := resp.Body.Read(part)
		got += n
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("cut after %d of %d bytes: %v", got, size, err)
		}
	}
	if status := resp.Trailer.Get("Grpc-Status"); got < size || status != "0" {
		t.Fatalf("got %d of %d bytes, grpc-status %q", got, size, status)
	}
}

// What a closed connection wrote before still reaches a client that reads, and
// the status of the call after it.
func TestServerCloseDeliversTheEnd(t *testing.T) {
	for _, path := range []string{"/service/Tun", "/service/TunMulti"} {
		request := serveRaw(t, func(_ context.Context, conn stat.Connection) {
			_, _ = conn.Write(make([]byte, 32<<10))
			_ = conn.Close()
		})
		resp := request(http.MethodPost, path, "application/grpc")
		body, err := io.ReadAll(resp.Body)
		if err != nil || len(body) < 32<<10 {
			t.Errorf("%s: read %d bytes, %v", path, len(body), err)
		}
		if status := resp.Trailer.Get("Grpc-Status"); status != "0" {
			t.Errorf("%s: grpc-status %q, want 0", path, status)
		}
	}
}

// Only a gRPC call gets to the inbound. Any other request for the path of the
// tunnel is answered as one for a path that does not exist, so it does not
// tell a stranger that the path is right.
func TestOnlyGRPCCallsReachTheInbound(t *testing.T) {
	called := make(chan struct{}, 8)
	request := serveRaw(t, func(_ context.Context, conn stat.Connection) {
		called <- struct{}{}
		_ = conn.Close()
	})
	for _, r := range [][3]string{
		{http.MethodGet, "/", ""},
		{http.MethodPost, "/service/None", "application/grpc"},
		{http.MethodGet, "/service/Tun", ""},
		{http.MethodGet, "/service/Tun", "application/grpc"},
		{http.MethodOptions, "/service/TunMulti", "application/grpc"},
		{http.MethodPost, "/service/Tun", ""},
		{http.MethodPost, "/service/Tun", "text/plain"},
	} {
		resp := request(r[0], r[1], r[2])
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("Content-Type") != "" {
			t.Errorf("%s %s %q: %s, content type %q, want 404 without one", r[0], r[1], r[2], resp.Status, resp.Header.Get("Content-Type"))
		}
	}
	for _, contentType := range []string{"application/grpc", "application/grpc+proto"} {
		if resp := request(http.MethodPost, "/service/Tun", contentType); resp.StatusCode != http.StatusOK {
			t.Errorf("a call with %q: %s", contentType, resp.Status)
		}
		select {
		case <-called:
		case <-time.After(5 * time.Second):
			t.Fatal("a call did not reach the inbound")
		}
	}
	if len(called) != 0 {
		t.Error("a request that is no call reached the inbound")
	}
}

// openCall sends the server a call over a connection of its own, and returns
// when the answer has begun. The call stays open.
func openCall(t *testing.T, server string, overTLS bool) (stdnet.Conn, *http2.Framer) {
	t.Helper()
	conn, err := stdnet.Dial("tcp", server)
	if err != nil {
		t.Fatal(err)
	}
	if overTLS {
		conn = gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
	}
	must(conn.SetDeadline(time.Now().Add(10 * time.Second)))
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for _, field := range [][2]string{{":method", "POST"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/service/Tun"}, {"content-type", "application/grpc"}} {
		must(encoder.WriteField(hpack.HeaderField{Name: field[0], Value: field[1]}))
	}
	_, err = io.WriteString(conn, http2.ClientPreface)
	must(err)
	framer := http2.NewFramer(conn, conn)
	must(framer.WriteSettings())
	must(framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true}))
	for {
		frame, err := framer.ReadFrame()
		must(err)
		if frame.Header().Type == http2.FrameHeaders {
			return conn, framer
		}
	}
}

func listenService(t *testing.T, overTLS bool, handler internet.ConnHandler) string {
	t.Helper()
	settings := &internet.MemoryStreamConfig{
		ProtocolName: "grpc", ProtocolSettings: &Config{ServiceName: "service"}, FinalMask: internet.NewFinalMask(nil, nil, nil),
	}
	if overTLS {
		certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
		settings.SecurityType = "tls"
		settings.SecuritySettings = &tls.Config{Certificate: []*tls.Certificate{tls.ParseCertificate(certificate)}}
	}
	listener, err := Listen(t.Context(), net.LocalHostIP, tcp.PickPort(), settings, handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().String()
}

// A connection that ended in the middle of a call stayed in memory until the
// idle timeout of net/http had passed, which it starts anew while it ends the
// calls of a closed connection. A proxy in front of the server can open a
// connection for each call.
func TestServerKeepsNothingOfAClosedConnection(t *testing.T) {
	heap := func() uint64 {
		var stats runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	for name, overTLS := range map[string]bool{"cleartext": false, "TLS": true} { // what a connection takes is mostly TLS
		t.Run(name, func(t *testing.T) {
			server := listenService(t, overTLS, func(ctx context.Context, conn stat.Connection) {
				<-ctx.Done() // the call lasts as long as the connection
				_ = conn.Close()
			})
			call := func() {
				conn, _ := openCall(t, server, overTLS)
				_ = conn.Close()
			}
			for range 50 {
				call()
			}
			before := heap()
			const calls = 300
			for range calls {
				call()
			}
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) { // the last ones are still ending
				after := heap()
				if after < before+calls*2048 {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("the server holds %d bytes for each closed connection", (after-before)/calls)
				}
			}
		})
	}
}

// The timer of a connection goes with it, whatever state it ended in.
func TestIdleConnsForgetAClosedConnection(t *testing.T) {
	conns := &idleConns{timeout: time.Hour, timers: make(map[net.Conn]*time.Timer)}
	for _, states := range [][]http.ConnState{
		{http.StateNew, http.StateClosed},
		{http.StateNew, http.StateActive, http.StateIdle, http.StateClosed},
		{http.StateNew, http.StateActive, http.StateIdle, http.StateActive, http.StateIdle, http.StateClosed}, // net/http is idle once more
	} {
		conn, _ := stdnet.Pipe()
		var timer *time.Timer
		for _, state := range states {
			conns.connState(conn, state)
			if conns.timers[conn] != nil {
				timer = conns.timers[conn]
			}
		}
		if len(conns.timers) != 0 || timer != nil && timer.Stop() {
			t.Errorf("after %v a timer is left", states)
		}
	}
}

// A connection without calls is closed, and one with a call is not.
func TestServerClosesAnIdleConnection(t *testing.T) {
	defer func(d time.Duration) { idleTimeout = d }(idleTimeout)
	idleTimeout = 200 * time.Millisecond
	release := make(chan struct{})
	server := listenService(t, false, func(ctx context.Context, conn stat.Connection) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		_ = conn.Close()
	})
	conn, framer := openCall(t, server, false)
	defer conn.Close()
	ended := make(chan error, 1)
	go func() {
		for {
			if _, err := framer.ReadFrame(); err != nil {
				ended <- err
				return
			}
		}
	}()
	select {
	case err := <-ended:
		t.Fatalf("a connection with a call ended: %v", err)
	case <-time.After(3 * idleTimeout):
	}
	close(release)
	select {
	case err := <-ended:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("an idle connection ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an idle connection stays open")
	}
}
