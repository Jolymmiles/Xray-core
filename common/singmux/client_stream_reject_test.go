package singmux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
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

// The Xray H2MUX client keeps its carrier when the real Service refuses a
// stream for want of a handshake slot, also while it uploads: the server's
// refusal must reach the client's write as a refusal and not as a broken
// carrier, or every refused stream costs a new TLS or REALITY handshake
// (SMB-7). A refusal that ended the response after its 200 closed the
// request body under a write, which the client took for a broken carrier
// (review R2-2 of #103). With the retry budget spent the refusal is
// Dispatch's error, at once.
func TestClientKeepsItsH2MuxCarrierWhenTheServiceRefusesAStream(t *testing.T) {
	for _, upload := range []int{0, 512 << 10} {
		t.Run(fmt.Sprintf("%d bytes after the request", upload), func(t *testing.T) {
			for run := range 10 {
				requireH2MuxRefusalKeepsTheCarrier(t, run, upload)
			}
		})
	}
}

func requireH2MuxRefusalKeepsTheCarrier(t *testing.T, run, upload int) {
	t.Helper()
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 64)})
	service.carrierReservedHandshakes = 0
	service.maxPendingHandshakes = 1
	// Another carrier holds the only slot.
	holder, closeHolder := startH2MuxService(t, service, []byte{0, protocolH2MUX})
	defer closeHolder()
	holdResponse, holdWriter := openH2MuxHolding(t, holder, service)
	defer holdResponse.Body.Close()
	defer holdWriter.Close()

	dialer := &countingServiceDialer{service: service}
	client := &Client{
		dialer:                  dialer,
		protocol:                "h2mux",
		logicalHalfClose:        "off",
		maxConnections:          1,
		streamLimit:             defaultMinStreams,
		carrierHandshakeTimeout: handshakeTimeout,
	}
	defer client.Close()

	clientLink, peerLink := linkPair()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := peerLink.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("hello"))}); err != nil {
		t.Fatal(err)
	}
	uploaded := make(chan struct{})
	go func() {
		defer close(uploaded)
		for sent := 0; sent < upload; sent += buf.Size {
			if err := peerLink.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(make([]byte, buf.Size))}); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = common.Interrupt(peerLink.Writer)
		<-uploaded
	}()
	dispatched := make(chan error, 1)
	go func() {
		dispatched <- client.Dispatch(ctx, clientLink, X.TCPDestination(X.DomainAddress("example.com"), 443))
	}()
	var err error
	select {
	case err = <-dispatched:
	case <-ctx.Done():
		t.Fatalf("run %d: Dispatch did not end within 5 s of a refusal", run)
	}
	if err == nil {
		t.Fatalf("run %d: Dispatch of a refused stream returned no error", run)
	}
	if dials := dialer.dials.Load(); dials != 1 {
		t.Fatalf("run %d: carrier dials = %d, want 1: a refused stream retired a healthy carrier (%v)", run, dials, err)
	}
}

// The transport closes the request body of a stream that ended in any way, so
// a write that meets it reads the stream's status byte first. Only a 200 whose
// body ended before that byte is a refusal; a broken carrier and a stream
// that ended after its status are not, and keep the byte for the reader.
func TestH2ClientStreamTellsARefusalFromOtherEnds(t *testing.T) {
	const runs = 20
	t.Run("refusal", func(t *testing.T) {
		service := NewService(&echoDispatcher{target: make(chan X.Destination, 64)})
		service.carrierReservedHandshakes = 0
		service.maxPendingHandshakes = 1
		holder, closeHolder := startH2MuxService(t, service, []byte{0, protocolH2MUX})
		defer closeHolder()
		holdResponse, holdWriter := openH2MuxHolding(t, holder, service)
		defer holdResponse.Body.Close()
		defer holdWriter.Close()
		client, closeClient := startH2MuxService(t, service, []byte{0, protocolH2MUX})
		defer closeClient()
		// The test's carrier is inside startH2MuxService; the stream takes only
		// its addresses from the session's connection.
		addresses, other := net.Pipe()
		defer addresses.Close()
		defer other.Close()
		session := &h2ClientSession{connection: addresses, client: client}
		for run := range runs {
			writeErr, n, readErr := writeUntilTheBodyCloses(t, session, len(admissionRequest(t)), nil, run%2 == 1)
			if writeErr != errH2StreamRefused || n != 0 || readErr != errH2StreamRefused {
				t.Fatalf("run %d: write %v, read (%d, %v); want %v for both", run, writeErr, n, readErr, errH2StreamRefused)
			}
		}
	})
	t.Run("broken carrier", func(t *testing.T) {
		for run := range runs {
			service := NewService(&echoDispatcher{target: make(chan X.Destination, 4)})
			clientConnection, serverConnection := net.Pipe()
			ctx, cancel := context.WithCancel(context.Background())
			served := make(chan struct{})
			go func() {
				defer close(served)
				_ = service.NewConnection(ctx, serverConnection)
			}()
			if _, err := clientConnection.Write([]byte{0, protocolH2MUX}); err != nil {
				t.Fatal(err)
			}
			client, err := (&http2.Transport{}).NewClientConn(clientConnection)
			if err != nil {
				t.Fatal(err)
			}
			session := &h2ClientSession{connection: clientConnection, client: client}
			writeErr, n, readErr := writeUntilTheBodyCloses(t, session, 2, func() { _ = serverConnection.Close() }, run%2 == 1)
			_ = client.Close()
			cancel()
			<-served
			if writeErr != io.ErrClosedPipe || n != 0 || readErr == nil || streamRefused(readErr) {
				t.Fatalf("run %d: write %v, read (%d, %v); want a closed pipe and a broken stream", run, writeErr, n, readErr)
			}
		}
	})
	t.Run("end after the status", func(t *testing.T) {
		clientConnection, serverConnection := net.Pipe()
		defer serverConnection.Close()
		go (&http2.Server{}).ServeConn(serverConnection, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.WriteHeader(http.StatusOK)
			writer.(http.Flusher).Flush()
			if _, _, err := readStreamRequest(request.Body); err != nil {
				return
			}
			_ = writeStreamResponse(writer, nil)
		})})
		client, err := (&http2.Transport{}).NewClientConn(clientConnection)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		session := &h2ClientSession{connection: clientConnection, client: client}
		for run := range runs {
			writeErr, n, readErr := writeUntilTheBodyCloses(t, session, len(admissionRequest(t)), nil, run%2 == 1)
			if writeErr != io.ErrClosedPipe || n != 1 || readErr != nil {
				t.Fatalf("run %d: write %v, read (%d, %v); want a closed pipe and the status byte", run, writeErr, n, readErr)
			}
		}
	})
}

// writeUntilTheBodyCloses opens a stream, writes the first requestBytes of a
// stream request, runs afterHeaders once the response headers are in, and
// writes until a write fails. It returns that error and the stream's first
// read, which runs beside the writes when readFirst is set.
func writeUntilTheBodyCloses(t *testing.T, session *h2ClientSession, requestBytes int, afterHeaders func(), readFirst bool) (error, int, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connection, err := session.OpenStream(ctx, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	// A server that holds the stream open fails the caller's check of the
	// write error instead of hanging the package.
	deadline, _ := ctx.Deadline()
	if err := connection.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	type readResult struct {
		n   int
		err error
	}
	read := make(chan readResult, 1)
	startRead := func() {
		go func() {
			n, err := connection.Read(make([]byte, 64))
			read <- readResult{n, err}
		}()
	}
	if readFirst {
		startRead()
	}
	if _, err := connection.Write(admissionRequest(t)[:requestBytes]); err != nil {
		t.Fatalf("stream request: %v", err)
	}
	if afterHeaders != nil {
		select {
		case <-connection.(*h2ClientStream).reader.(*h2Response).done:
		case <-ctx.Done():
			t.Fatal("no response headers within 5 s")
		}
		afterHeaders()
	}
	var writeErr error
	for chunk := make([]byte, 1024); writeErr == nil; {
		_, writeErr = connection.Write(chunk)
	}
	if !readFirst {
		startRead()
	}
	select {
	case result := <-read:
		return writeErr, result.n, result.err
	case <-ctx.Done():
		t.Fatal("the stream's first read did not end")
		return nil, 0, nil
	}
}
