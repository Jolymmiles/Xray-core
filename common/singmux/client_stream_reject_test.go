package singmux

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	localsmux "github.com/xtls/xray-core/common/singmux/internal/mplsmux"
	"golang.org/x/net/http2"
)

// rejectFirstStreamDialer serves SMUX carriers. The first stream of the
// test is closed before its status, as a server does when its admission is
// full, while its carrier stays open; every later stream gets its status and
// an echo.
type rejectFirstStreamDialer struct {
	dials    atomic.Int32
	rejected atomic.Bool
}

func (d *rejectFirstStreamDialer) DialContext(context.Context, X.Destination) (net.Conn, error) {
	d.dials.Add(1)
	clientConn, serverConn := net.Pipe()
	go func() {
		defer serverConn.Close()
		if _, err := readCarrierRequest(serverConn); err != nil {
			return
		}
		config := localsmux.DefaultConfig()
		config.KeepAliveDisabled = true
		session, err := localsmux.Server(serverConn, config)
		if err != nil {
			return
		}
		defer session.Close()
		for {
			stream, err := session.AcceptStream()
			if err != nil {
				return
			}
			if d.rejected.CompareAndSwap(false, true) {
				_, _, _ = readStreamRequest(stream)
				_ = stream.Close()
				continue
			}
			go func() {
				defer stream.Close()
				if _, _, err := readStreamRequest(stream); err != nil {
					return
				}
				if err := writeStreamResponse(stream, nil); err != nil {
					return
				}
				_, _ = io.Copy(stream, stream)
			}()
		}
	}()
	return clientConn, nil
}

// A stream closed before its status while its carrier stays open is a
// stream-level reject, such as a full server admission. The client replays
// the stream on the same carrier instead of retiring a healthy carrier and
// dialing a new one, which costs a TLS or REALITY handshake per rejected
// stream (SMB-7).
func TestClientKeepsTheCarrierOfAStreamRejectedBeforeItsStatus(t *testing.T) {
	dialer := &rejectFirstStreamDialer{}
	client := &Client{
		dialer:                  dialer,
		protocol:                "smux",
		logicalHalfClose:        "off",
		maxConnections:          1,
		streamLimit:             defaultMinStreams,
		carrierHandshakeTimeout: handshakeTimeout,
	}
	defer client.Close()

	destination := X.TCPDestination(X.DomainAddress("example.com"), 443)
	clientLink, peerLink := linkPair()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dispatchResult := make(chan error, 1)
	go func() { dispatchResult <- client.Dispatch(ctx, clientLink, destination) }()

	if err := peerLink.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("hello"))}); err != nil {
		t.Fatal(err)
	}
	type readResult struct {
		buffers buf.MultiBuffer
		err     error
	}
	response := make(chan readResult, 1)
	go func() {
		buffers, err := peerLink.Reader.ReadMultiBuffer()
		response <- readResult{buffers: buffers, err: err}
	}()
	select {
	case result := <-response:
		if result.err != nil {
			t.Fatalf("read after a stream-level reject: %v", result.err)
		}
		got := result.buffers.String()
		buf.ReleaseMulti(result.buffers)
		if got != "hello" {
			t.Fatalf("response = %q, want hello", got)
		}
	case err := <-dispatchResult:
		t.Fatalf("dispatch ended instead of replaying the rejected stream: %v", err)
	case <-ctx.Done():
		t.Fatal("the rejected stream was not replayed")
	}
	if got := dialer.dials.Load(); got != 1 {
		t.Fatalf("carrier dials = %d, want 1: a stream-level reject retired a healthy carrier", got)
	}
	cancel()
	select {
	case <-dispatchResult:
	case <-time.After(time.Second):
		t.Fatal("dispatch did not stop after cancellation")
	}
}

// refuseFirstH2StreamDialer serves H2MUX carriers that answer the test's
// first CONNECT with 503, as a server with a full admission does, and later
// ones with 200, the status and an echo.
type refuseFirstH2StreamDialer struct {
	dials   atomic.Int32
	refused atomic.Bool
}

type flushingResponseWriter struct {
	writer  http.ResponseWriter
	flusher http.Flusher
}

func (w flushingResponseWriter) Write(payload []byte) (int, error) {
	n, err := w.writer.Write(payload)
	w.flusher.Flush()
	return n, err
}

func (d *refuseFirstH2StreamDialer) DialContext(context.Context, X.Destination) (net.Conn, error) {
	d.dials.Add(1)
	clientConn, serverConn := net.Pipe()
	go func() {
		defer serverConn.Close()
		if _, err := readCarrierRequest(serverConn); err != nil {
			return
		}
		(&http2.Server{}).ServeConn(serverConn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if d.refused.CompareAndSwap(false, true) {
				http.Error(writer, "too many pending handshakes", http.StatusServiceUnavailable)
				return
			}
			writer.WriteHeader(http.StatusOK)
			flusher := writer.(http.Flusher)
			flusher.Flush()
			if _, _, err := readStreamRequest(request.Body); err != nil {
				return
			}
			out := flushingResponseWriter{writer: writer, flusher: flusher}
			if err := writeStreamResponse(out, nil); err != nil {
				return
			}
			_, _ = io.Copy(out, request.Body)
		})})
	}()
	return clientConn, nil
}

// An H2MUX stream answered with 503 on a carrier that works is replayed on
// that carrier, as an SMUX stream refused before its status is (SMB-7).
func TestClientKeepsTheH2MuxCarrierOfARefusedStream(t *testing.T) {
	dialer := &refuseFirstH2StreamDialer{}
	client := &Client{
		dialer:                  dialer,
		protocol:                "h2mux",
		logicalHalfClose:        "off",
		maxConnections:          1,
		streamLimit:             defaultMinStreams,
		carrierHandshakeTimeout: handshakeTimeout,
	}
	defer client.Close()

	destination := X.TCPDestination(X.DomainAddress("example.com"), 443)
	clientLink, peerLink := linkPair()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dispatchResult := make(chan error, 1)
	go func() { dispatchResult <- client.Dispatch(ctx, clientLink, destination) }()

	if err := peerLink.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("hello"))}); err != nil {
		t.Fatal(err)
	}
	response := make(chan string, 1)
	go func() {
		buffers, err := peerLink.Reader.ReadMultiBuffer()
		got := buffers.String()
		buf.ReleaseMulti(buffers)
		if err != nil {
			got = "error: " + err.Error()
		}
		response <- got
	}()
	select {
	case got := <-response:
		if got != "hello" {
			t.Fatalf("response = %q, want hello", got)
		}
	case err := <-dispatchResult:
		t.Fatalf("dispatch ended instead of replaying the refused stream: %v", err)
	case <-ctx.Done():
		t.Fatal("the refused stream was not replayed")
	}
	if got := dialer.dials.Load(); got != 1 {
		t.Fatalf("carrier dials = %d, want 1: a 503 retired a healthy carrier", got)
	}
	cancel()
	select {
	case <-dispatchResult:
	case <-time.After(time.Second):
		t.Fatal("dispatch did not stop after cancellation")
	}
}

// refuseFirstOpenSession is a carrier that works but whose first stream the
// server refuses before the client holds it, as an H2MUX 503 that arrives
// before the CONNECT returns. Later streams get the status and an echo.
type refuseFirstOpenSession struct {
	opens  atomic.Int32
	closed atomic.Bool
	peers  sync.WaitGroup
}

func (s *refuseFirstOpenSession) OpenStream(_ context.Context, accounted func()) (net.Conn, error) {
	accounted()
	if s.opens.Add(1) == 1 {
		return nil, &h2StatusError{code: http.StatusServiceUnavailable}
	}
	clientConn, serverConn := net.Pipe()
	s.peers.Add(1)
	go func() {
		defer s.peers.Done()
		defer serverConn.Close()
		if _, _, err := readStreamRequest(serverConn); err != nil {
			return
		}
		if err := writeStreamResponse(serverConn, nil); err != nil {
			return
		}
		_, _ = io.Copy(serverConn, serverConn)
	}()
	return clientConn, nil
}

func (s *refuseFirstOpenSession) NumStreams() int { return 0 }
func (s *refuseFirstOpenSession) IsClosed() bool  { return s.closed.Load() }
func (s *refuseFirstOpenSession) Close() error {
	s.closed.Store(true)
	return nil
}

// A stream refused while it opens keeps its carrier and is opened again: the
// race between an H2MUX 503 and the CONNECT must not decide whether a
// healthy carrier is retired (SMB-7).
func TestClientReopensAStreamRefusedWhileItOpens(t *testing.T) {
	session := &refuseFirstOpenSession{}
	dialErr := errors.New("the client dialed a new carrier")
	client := &Client{
		dialer:           &errorDialer{err: dialErr},
		protocol:         "h2mux",
		logicalHalfClose: "off",
		maxConnections:   1,
		streamLimit:      defaultMinStreams,
		sessions:         []clientSession{session},
	}
	t.Cleanup(func() {
		_ = client.Close()
		session.peers.Wait()
	})

	destination := X.TCPDestination(X.DomainAddress("example.com"), 443)
	clientLink, peerLink := linkPair()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dispatchResult := make(chan error, 1)
	go func() { dispatchResult <- client.Dispatch(ctx, clientLink, destination) }()

	if err := peerLink.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("hello"))}); err != nil {
		t.Fatal(err)
	}
	response := make(chan string, 1)
	go func() {
		buffers, err := peerLink.Reader.ReadMultiBuffer()
		got := buffers.String()
		buf.ReleaseMulti(buffers)
		if err != nil {
			got = "error: " + err.Error()
		}
		response <- got
	}()
	select {
	case got := <-response:
		if got != "hello" {
			t.Fatalf("response = %q, want hello", got)
		}
	case err := <-dispatchResult:
		t.Fatalf("dispatch ended instead of reopening the refused stream: %v", err)
	case <-ctx.Done():
		t.Fatal("the refused stream was not reopened")
	}
	if session.IsClosed() {
		t.Fatal("a refused stream closed its healthy carrier")
	}
	cancel()
	select {
	case <-dispatchResult:
	case <-time.After(time.Second):
		t.Fatal("dispatch did not stop after cancellation")
	}
}
