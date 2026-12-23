// SPDX-License-Identifier: MPL-2.0

package singmux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"golang.org/x/net/http2"
)

type deadlineResponseWriter struct {
	header           http.Header
	mu               sync.Mutex
	writeDeadline    time.Time
	flushHadDeadline bool
}

type handlerLifecycleResponseWriter struct {
	header       http.Header
	mu           sync.Mutex
	finished     bool
	flushStarted chan struct{}
	flushRelease chan struct{}
}

func (w *handlerLifecycleResponseWriter) Header() http.Header { return w.header }
func (*handlerLifecycleResponseWriter) WriteHeader(int)       {}
func (*handlerLifecycleResponseWriter) Write(payload []byte) (int, error) {
	return len(payload), nil
}

func (w *handlerLifecycleResponseWriter) FlushError() error {
	if w.flushStarted != nil {
		close(w.flushStarted)
		<-w.flushRelease
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.finished {
		panic("Header called after Handler finished")
	}
	return nil
}
func (*handlerLifecycleResponseWriter) SetReadDeadline(time.Time) error  { return nil }
func (*handlerLifecycleResponseWriter) SetWriteDeadline(time.Time) error { return nil }
func (w *handlerLifecycleResponseWriter) finish() {
	w.mu.Lock()
	w.finished = true
	w.mu.Unlock()
}

type captureLinkWriterDispatcher struct {
	*echoDispatcher
	writer chan buf.Writer
}

func (d *captureLinkWriterDispatcher) DispatchLink(_ context.Context, _ X.Destination, link *buf.Link) error {
	d.writer <- link.Writer
	return nil
}

func writeCaptured(writer buf.Writer, payload []byte) (err error, panicValue any) {
	defer func() { panicValue = recover() }()
	err = writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(payload)})
	return
}

func (w *deadlineResponseWriter) Header() http.Header { return w.header }
func (*deadlineResponseWriter) WriteHeader(int)       {}
func (*deadlineResponseWriter) Write(payload []byte) (int, error) {
	return len(payload), nil
}

func (w *deadlineResponseWriter) FlushError() error {
	w.mu.Lock()
	w.flushHadDeadline = !w.writeDeadline.IsZero()
	w.mu.Unlock()
	return nil
}
func (*deadlineResponseWriter) SetReadDeadline(time.Time) error { return nil }
func (w *deadlineResponseWriter) SetWriteDeadline(deadline time.Time) error {
	w.mu.Lock()
	w.writeDeadline = deadline
	w.mu.Unlock()
	return nil
}

func TestServiceAcceptsH2MuxTCPStream(t *testing.T) {
	for _, test := range []struct {
		name   string
		header []byte
	}{
		{name: "plain", header: []byte{0, 2}},
		{name: "version one without padding", header: []byte{1, 2, 0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dispatcher := &echoDispatcher{target: make(chan X.Destination, 1)}
			client, closeCarrier := startH2MuxService(t, NewService(dispatcher), test.header)
			defer closeCarrier()

			destination := X.TCPDestination(X.DomainAddress("example.com"), 443)
			response, bodyWriter := openH2MuxStream(t, client)
			defer response.Body.Close()
			if err := writeStreamRequest(bodyWriter, 0, destination); err != nil {
				t.Fatal(err)
			}
			if _, err := bodyWriter.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			if err := bodyWriter.Close(); err != nil {
				t.Fatal(err)
			}

			if response.StatusCode != http.StatusOK {
				t.Fatalf("HTTP status = %d, want 200", response.StatusCode)
			}
			if err := readStreamResponse(response.Body); err != nil {
				t.Fatal(err)
			}
			payload, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(payload) != "hello" {
				t.Fatalf("response = %q, want hello", payload)
			}
			select {
			case target := <-dispatcher.target:
				if target != destination {
					t.Fatalf("target = %s, want %s", target, destination)
				}
			case <-time.After(time.Second):
				t.Fatal("server did not dispatch H2MUX stream")
			}
		})
	}
}

func TestServiceAcceptsH2MuxUDPStream(t *testing.T) {
	dispatcher := &echoDispatcher{target: make(chan X.Destination, 1)}
	client, closeCarrier := startH2MuxService(t, NewService(dispatcher), []byte{0, 2})
	defer closeCarrier()

	defaultDestination := X.UDPDestination(X.DomainAddress("default.example"), 53)
	packetDestination := X.UDPDestination(X.DomainAddress("packet.example"), 5353)
	response, bodyWriter := openH2MuxStream(t, client)
	defer response.Body.Close()
	if err := writeStreamRequest(bodyWriter, streamFlagUDP|streamFlagPacketAddr, defaultDestination); err != nil {
		t.Fatal(err)
	}
	if err := writePacket(bodyWriter, packetDestination, []byte("query")); err != nil {
		t.Fatal(err)
	}
	if err := bodyWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := readStreamResponse(response.Body); err != nil {
		t.Fatal(err)
	}
	gotDestination, payload, err := readPacket(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if gotDestination != packetDestination || string(payload) != "query" {
		t.Fatalf("packet = %s %q, want %s query", gotDestination, payload, packetDestination)
	}
}

// A stream whose request starts to arrive while its H2MUX carrier is at its
// pending-handshake cap is closed at once, before its status.
func TestServiceBoundsH2MuxPendingHandshakes(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 1)})
	service.carrierPendingHandshakes = 1
	client, closeCarrier := startH2MuxService(t, service, []byte{0, 2})
	defer closeCarrier()

	firstResponse, firstWriter := openH2MuxHolding(t, client, service)
	defer firstResponse.Body.Close()
	defer firstWriter.Close()

	secondResponse, secondWriter := openH2MuxStream(t, client)
	defer secondResponse.Body.Close()
	defer secondWriter.Close()
	requireH2MuxRefusedAtOnce(t, secondResponse, secondWriter, "the stream past the carrier's cap")
}

type lateH2OwnershipProbe struct {
	dispatches int
	leases     int
	owners     int
}

func (p *lateH2OwnershipProbe) ServeHTTP(http.ResponseWriter, *http.Request) {
	p.dispatches++
	p.leases++
	p.owners++
}

func TestServiceH2MuxWrapperRejectsLateHandlerBeforeOwnership(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	owner := &serviceCarrier{Conn: server, ctx: ctx, cancel: cancel}
	owner.handlerCond = sync.NewCond(&owner.handlerMu)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}

	probe := new(lateH2OwnershipProbe)
	handler := owner.wrapH2MuxHandler(probe)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodConnect, "https://example.com", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("late H2 handler status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if probe.dispatches != 0 || probe.leases != 0 || probe.owners != 0 {
		t.Fatalf("late H2 handler ownership = dispatches %d, leases %d, owners %d; want all zero",
			probe.dispatches, probe.leases, probe.owners)
	}
	owner.handlerMu.Lock()
	handlers := owner.handlers
	owner.handlerMu.Unlock()
	if handlers != 0 {
		t.Fatalf("late H2 handler registrations = %d, want 0", handlers)
	}
}

func TestServiceCloseCancelsH2MUXHandlerAndWaitsForServeConn(t *testing.T) {
	dispatcher := &lifecycleBlockingDispatcher{
		echoDispatcher: &echoDispatcher{target: make(chan X.Destination, 1)},
		started:        make(chan struct{}),
		canceled:       make(chan struct{}),
		finished:       make(chan struct{}),
		release:        make(chan struct{}),
	}
	service := NewService(dispatcher)
	client, closeCarrier := startH2MuxService(t, service, []byte{0, 2})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(dispatcher.release) }) }
	t.Cleanup(func() {
		release()
		closeCarrier()
	})

	response, bodyWriter := openH2MuxStream(t, client)
	t.Cleanup(func() {
		_ = bodyWriter.Close()
		_ = response.Body.Close()
	})
	if err := writeStreamRequest(bodyWriter, 0, X.TCPDestination(X.DomainAddress("example.com"), 443)); err != nil {
		t.Fatal(err)
	}
	if err := readStreamResponse(response.Body); err != nil {
		t.Fatal(err)
	}
	waitSignal(t, dispatcher.started, "H2MUX handler did not enter the dispatcher")

	closeResult := make(chan error, 1)
	go func() { closeResult <- service.Close() }()
	waitSignal(t, dispatcher.canceled, "Service.Close did not cancel the H2MUX handler context")
	select {
	case err := <-closeResult:
		t.Fatalf("Service.Close returned before the H2MUX handler completed: %v", err)
	default:
	}

	release()
	waitSignal(t, dispatcher.finished, "H2MUX handler did not finish")
	if err := waitResult(t, closeResult, "Service.Close did not wait for H2MUX ServeConn completion"); err != nil {
		t.Fatalf("Service.Close error = %v", err)
	}
}

func TestServiceH2MuxCarrierCloseCancelsHandler(t *testing.T) {
	dispatcher := &blockingServiceDispatcher{
		echoDispatcher: &echoDispatcher{target: make(chan X.Destination, 1)},
		started:        make(chan struct{}, 1),
		finished:       make(chan struct{}, 1),
		release:        make(chan struct{}),
	}
	client, closeCarrier := startH2MuxService(t, NewService(dispatcher), []byte{0, 2})
	response, bodyWriter := openH2MuxStream(t, client)
	destination := X.TCPDestination(X.DomainAddress("example.com"), 443)
	if err := writeStreamRequest(bodyWriter, 0, destination); err != nil {
		t.Fatal(err)
	}
	if err := readStreamResponse(response.Body); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dispatcher.started:
	case <-time.After(time.Second):
		t.Fatal("H2MUX handler did not enter dispatcher")
	}

	closeCarrier()
	_ = bodyWriter.Close()
	_ = response.Body.Close()
	select {
	case <-dispatcher.finished:
	case <-time.After(time.Second):
		t.Fatal("H2MUX handler was not canceled by carrier close")
	}
}

func TestServiceH2MuxBoundsInitialResponseFlush(t *testing.T) {
	var requestBody bytes.Buffer
	if err := writeStreamRequest(&requestBody, 0, X.TCPDestination(X.DomainAddress("example.com"), 443)); err != nil {
		t.Fatal(err)
	}
	writer := &deadlineResponseWriter{header: make(http.Header)}
	request := (&http.Request{
		Method: http.MethodConnect,
		Body:   io.NopCloser(&requestBody),
	}).WithContext(context.Background())
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	service := NewService(&handshakeBenchmarkDispatcher{echoDispatcher: &echoDispatcher{target: make(chan X.Destination, 1)}})
	service.handleH2MuxStream(writer, request, server, testServiceCarrier(t, server), newServerBrutalController(request.Context(), service.setBrutalOptions), session.PresenceScope{})

	writer.mu.Lock()
	flushHadDeadline := writer.flushHadDeadline
	deadlineAfterHandshake := writer.writeDeadline
	writer.mu.Unlock()
	if !flushHadDeadline {
		t.Fatal("initial HTTP 200 flush had no write deadline")
	}
	if !deadlineAfterHandshake.IsZero() {
		t.Fatalf("write deadline remained set after handshake: %v", deadlineAfterHandshake)
	}
}

func TestServiceH2MuxRejectsWriteAfterHandlerReturns(t *testing.T) {
	var requestBody bytes.Buffer
	if err := writeStreamRequest(&requestBody, 0, X.TCPDestination(X.DomainAddress("example.com"), 443)); err != nil {
		t.Fatal(err)
	}
	dispatcher := &captureLinkWriterDispatcher{
		echoDispatcher: &echoDispatcher{target: make(chan X.Destination, 1)},
		writer:         make(chan buf.Writer, 1),
	}
	service := NewService(dispatcher)
	response := &handlerLifecycleResponseWriter{header: make(http.Header)}
	request := (&http.Request{Method: http.MethodConnect, Body: io.NopCloser(&requestBody)}).WithContext(context.Background())
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	service.handleH2MuxStream(response, request, server, testServiceCarrier(t, server), newServerBrutalController(request.Context(), service.setBrutalOptions), session.PresenceScope{})
	response.finish()
	err, panicValue := writeCaptured(<-dispatcher.writer, []byte("late tail"))
	if panicValue != nil {
		t.Fatalf("late H2MUX write panicked: %v", panicValue)
	}
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late H2MUX write error = %v, want net.ErrClosed", err)
	}
}

func TestH2MuxServerStreamCloseWaitsForActiveFlush(t *testing.T) {
	response := &handlerLifecycleResponseWriter{
		header:       make(http.Header),
		flushStarted: make(chan struct{}),
		flushRelease: make(chan struct{}),
	}
	stream := &h2MuxServerStream{
		body:       io.NopCloser(bytes.NewReader(nil)),
		writer:     response,
		controller: http.NewResponseController(response),
		ctx:        context.Background(),
	}
	writeResult := make(chan error, 1)
	go func() {
		_, err := stream.Write([]byte("tail"))
		writeResult <- err
	}()
	waitSignal(t, response.flushStarted, "H2MUX write did not reach Flush")
	closeResult := make(chan error, 1)
	closeStarted := make(chan struct{})
	go func() {
		close(closeStarted)
		closeResult <- stream.Close()
	}()
	waitSignal(t, closeStarted, "stream Close did not start")
	select {
	case err := <-closeResult:
		close(response.flushRelease)
		waitResult(t, writeResult, "active H2MUX write did not finish")
		t.Fatalf("stream Close returned before active Flush completed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(response.flushRelease)
	if err := waitResult(t, writeResult, "active H2MUX write did not finish"); err != nil {
		t.Fatalf("active H2MUX write error = %v", err)
	}
	if err := waitResult(t, closeResult, "stream Close did not finish"); err != nil {
		t.Fatalf("stream Close error = %v", err)
	}
}

func TestServiceH2MuxBrutalSharesOneNegotiationPerCarrier(t *testing.T) {
	dispatcher := &echoDispatcher{target: make(chan X.Destination, 1)}
	service := NewService(dispatcher)
	applied := make(chan uint64, 2)
	service.setBrutalOptions = func(_ net.Conn, rate uint64) error {
		applied <- rate
		return nil
	}
	client, closeCarrier := startH2MuxServiceWithContext(t, service, []byte{0, 2}, func(serverConnection net.Conn) context.Context {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Conn: serverConnection})
		return ContextWithServerBrutalOptions(ctx, BrutalOptions{
			Enabled: true, SendBPS: 70_000_000, ReceiveBPS: 60_000_000,
		})
	})
	defer closeCarrier()

	exchange := func() error {
		response, bodyWriter := openH2MuxStream(t, client)
		defer response.Body.Close()
		defer bodyWriter.Close()
		if err := writeStreamRequest(bodyWriter, 0, X.TCPDestination(X.DomainAddress(brutalExchangeDomain), 0)); err != nil {
			t.Fatal(err)
		}
		if err := writeBrutalRequest(bodyWriter, 80_000_000); err != nil {
			t.Fatal(err)
		}
		if err := readStreamResponse(response.Body); err != nil {
			t.Fatal(err)
		}
		_, err := readBrutalResponse(response.Body)
		return err
	}
	if err := exchange(); err != nil {
		t.Fatalf("first exchange failed: %v", err)
	}
	if err := exchange(); err == nil {
		t.Fatal("duplicate exchange succeeded")
	}
	if got := <-applied; got != 70_000_000 {
		t.Fatalf("applied rate = %d, want 70000000", got)
	}
	select {
	case got := <-applied:
		t.Fatalf("duplicate exchange reapplied rate %d", got)
	default:
	}
	select {
	case target := <-dispatcher.target:
		t.Fatalf("H2MUX control stream reached router: %s", target)
	default:
	}
}

func startH2MuxService(t *testing.T, service *Service, carrierHeader []byte) (*http2.ClientConn, func()) {
	t.Helper()
	return startH2MuxServiceWithContext(t, service, carrierHeader, func(net.Conn) context.Context {
		return context.Background()
	})
}

func startH2MuxServiceWithContext(t *testing.T, service *Service, carrierHeader []byte, carrierContext func(net.Conn) context.Context) (*http2.ClientConn, func()) {
	t.Helper()
	clientConnection, serverConnection := net.Pipe()
	ctx, cancel := context.WithCancel(carrierContext(serverConnection))
	result := make(chan error, 1)
	go func() { result <- service.NewConnection(ctx, serverConnection) }()
	if _, err := clientConnection.Write(carrierHeader); err != nil {
		cancel()
		_ = clientConnection.Close()
		t.Fatal(err)
	}
	client, err := (&http2.Transport{}).NewClientConn(clientConnection)
	if err != nil {
		cancel()
		_ = clientConnection.Close()
		t.Fatal(err)
	}
	return client, func() {
		_ = client.Close()
		cancel()
		_ = clientConnection.Close()
		select {
		case <-result:
		case <-time.After(time.Second):
			t.Error("H2MUX service did not stop after carrier close")
		}
	}
}

func openH2MuxStream(t *testing.T, client *http2.ClientConn) (*http.Response, *io.PipeWriter) {
	t.Helper()
	bodyReader, bodyWriter := io.Pipe()
	request := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "http", Host: "localhost"},
		Host:   "localhost",
		Header: make(http.Header),
		Body:   bodyReader,
	}
	responseResult := make(chan struct {
		response *http.Response
		err      error
	}, 1)
	go func() {
		response, err := client.RoundTrip(request)
		responseResult <- struct {
			response *http.Response
			err      error
		}{response, err}
	}()
	select {
	case result := <-responseResult:
		if result.err != nil {
			t.Fatal(result.err)
		}
		return result.response, bodyWriter
	case <-time.After(time.Second):
		_ = bodyWriter.Close()
		t.Fatal("H2MUX CONNECT did not receive response headers")
		return nil, nil
	}
}

// An H2MUX stream takes a handshake slot when its request starts to arrive,
// not at its CONNECT headers, as an SMUX stream does at its first data frame:
// a burst of new streams reaches the server as their headers and then their
// requests, and slots taken at the headers refused streams whose requests
// were on their way (SMB-14). The 200 still answers the headers at once.
func TestServiceAdmitsAnH2MuxStreamAtItsFirstData(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 1)})
	service.carrierPendingHandshakes = 1
	client, closeCarrier := startH2MuxService(t, service, []byte{0, 2})
	defer closeCarrier()

	for index := range 3 {
		response, writer := openH2MuxStream(t, client)
		defer response.Body.Close()
		defer writer.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("silent stream %d: HTTP status = %d, want 200", index+1, response.StatusCode)
		}
	}
	if pending, _, _, _ := carrierAdmission(service); pending != 0 {
		t.Fatalf("pending handshakes = %d with only silent streams, want 0", pending)
	}
	response, writer := openH2MuxStream(t, client)
	defer response.Body.Close()
	defer writer.Close()
	requireH2MuxServed(t, response, writer, 0, "a stream after three silent ones")
}

// openH2MuxHolding opens an H2MUX stream that sends the first byte of its
// request and no more, and waits until the server admitted it, so that it
// holds a handshake slot until the stream handshake deadline.
func openH2MuxHolding(t *testing.T, client *http2.ClientConn, service *Service) (*http.Response, *io.PipeWriter) {
	t.Helper()
	before, _, _, _ := carrierAdmission(service)
	response, writer := openH2MuxStream(t, client)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200", response.StatusCode)
	}
	if _, err := writer.Write(admissionRequest(t)[:1]); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if pending, _, _, _ := carrierAdmission(service); pending > before {
			return response, writer
		}
		if time.Now().After(deadline) {
			t.Fatal("the server took no handshake slot for the stream's first byte")
		}
	}
}

// requireH2MuxRefusedAtOnce checks that the server ended the stream before
// its status, without waiting for the stream handshake deadline: the refusal
// of an SMUX close frame.
func requireH2MuxRefusedAtOnce(t *testing.T, response *http.Response, writer *io.PipeWriter, what string) {
	t.Helper()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("%s: HTTP status = %d, want 200", what, response.StatusCode)
	}
	if _, err := writer.Write(admissionRequest(t)[:1]); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := response.Body.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case err := <-read:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("%s: read (%v), want the end of the stream before its status", what, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("%s: no refusal within 1 s", what)
	}
}

// requireH2MuxServed completes the request of an H2MUX stream that sent its
// first sent bytes, and requires status 0 and the echo.
func requireH2MuxServed(t *testing.T, response *http.Response, writer *io.PipeWriter, sent int, what string) {
	t.Helper()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("%s: HTTP status = %d, want 200", what, response.StatusCode)
	}
	if _, err := writer.Write(append(admissionRequest(t)[sent:], "ping"...)); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	served := make(chan error, 1)
	go func() {
		if err := readStreamResponse(response.Body); err != nil {
			served <- fmt.Errorf("stream status: %w, want 0", err)
			return
		}
		echo := make([]byte, 4)
		if _, err := io.ReadFull(response.Body, echo); err != nil || string(echo) != "ping" {
			served <- fmt.Errorf("echo (%q, %v), want %q", echo, err, "ping")
			return
		}
		served <- nil
	}()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: no echo within 2 s", what)
	}
}

// An H2MUX stream's handshake deadline counts from its CONNECT headers, as an
// SMUX stream's does from its open frame: a stream that waits in silence and
// then sends the first byte of its request holds its slot only for what is
// left of the timeout, not for a whole new one (review R2-1 of #103).
func TestServiceCountsTheH2MuxHandshakeDeadlineFromTheHeaders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 10 * time.Second
		service := NewService(&echoDispatcher{target: make(chan X.Destination, 4)})
		service.streamHandshakeTimeout = timeout
		client, closeCarrier := startH2MuxService(t, service, []byte{0, protocolH2MUX})
		defer closeCarrier()

		opened := time.Now()
		response, writer := openH2MuxStream(t, client)
		defer response.Body.Close()
		defer writer.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("HTTP status = %d, want 200 at the headers", response.StatusCode)
		}
		time.Sleep(timeout * 2 / 3)
		if _, err := writer.Write(admissionRequest(t)[:1]); err != nil {
			t.Fatalf("first byte of the request: %v", err)
		}
		// The server ends the admitted stream with its END_STREAM, or with
		// the RST_STREAM of its write deadline, whichever goes first.
		if n, err := response.Body.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("read (%d, %v), want the server's end of the stream", n, err)
		}
		if elapsed := time.Since(opened); elapsed != timeout {
			t.Fatalf("the server ended the stream %v after its headers, want %v", elapsed, timeout)
		}
	})
}
