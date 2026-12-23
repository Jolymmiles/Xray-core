package singmux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	X "github.com/xtls/xray-core/common/net"
	localsmux "github.com/xtls/xray-core/common/singmux/internal/mplsmux"
)

// admissionCarrier is a raw SMUX client carrier on a Service.
type admissionCarrier struct {
	session *localsmux.Session
	streams []*localsmux.Stream
}

func startAdmissionCarrier(t *testing.T, service *Service) *admissionCarrier {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = service.NewConnection(ctx, serverConn)
	}()
	if err := writeCarrierRequest(clientConn, protocolSMUX, nil); err != nil {
		cancel()
		t.Fatal(err)
	}
	config := localsmux.DefaultConfig()
	config.KeepAliveDisabled = true
	session, err := localsmux.Client(clientConn, config)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	carrier := &admissionCarrier{session: session}
	t.Cleanup(func() {
		for _, stream := range carrier.streams {
			_ = stream.Close()
		}
		_ = session.Close()
		cancel()
		_ = clientConn.Close()
		select {
		case <-served:
		case <-time.After(2 * time.Second):
			t.Error("NewConnection did not return after the carrier closed")
		}
	})
	return carrier
}

// openSilent opens a stream that sends no request. The server keeps it out of
// the handshake slots until its first data (mplsmux AcceptOnFirstData).
func (c *admissionCarrier) openSilent(t *testing.T) *localsmux.Stream {
	t.Helper()
	stream, err := c.session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	c.streams = append(c.streams, stream)
	return stream
}

// openHolding opens a stream that sends the first byte of its request and no
// more, so that it holds a handshake slot until the stream handshake
// deadline.
func (c *admissionCarrier) openHolding(t *testing.T) *localsmux.Stream {
	t.Helper()
	stream := c.openSilent(t)
	if _, err := stream.Write(admissionRequest(t)[:1]); err != nil {
		t.Fatal(err)
	}
	return stream
}

// admissionRequest is the stream request the admission tests send.
func admissionRequest(t *testing.T) []byte {
	t.Helper()
	var request bytes.Buffer
	if err := writeStreamRequest(&request, 0, X.TCPDestination(X.DomainAddress("example.com"), 443)); err != nil {
		t.Fatal(err)
	}
	return request.Bytes()
}

// requireRefusedAtOnce checks that the server closed the stream before its
// status, without waiting for the stream handshake deadline.
func requireRefusedAtOnce(t *testing.T, stream *localsmux.Stream, what string) {
	t.Helper()
	if err := stream.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err := stream.Read(make([]byte, 1))
	if err == nil {
		t.Fatalf("%s: the server answered, want a refusal", what)
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatalf("%s: no refusal within %s", what, time.Since(started))
	}
}

// requireAdmitted sends a request on a silent stream and checks that the
// server answers it with status 0 and an echo.
func requireAdmitted(t *testing.T, stream *localsmux.Stream, what string) {
	t.Helper()
	requireAdmittedAfter(t, stream, 0, what)
}

// requireHeldAdmitted completes the request of a stream from openHolding.
func requireHeldAdmitted(t *testing.T, stream *localsmux.Stream, what string) {
	t.Helper()
	requireAdmittedAfter(t, stream, 1, what)
}

func requireAdmittedAfter(t *testing.T, stream *localsmux.Stream, sent int, what string) {
	t.Helper()
	if _, err := stream.Write(admissionRequest(t)[sent:]); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if err := stream.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := readStreamResponse(stream); err != nil {
		t.Fatalf("%s: stream status: %v, want 0", what, err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(stream, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("%s: echo (%q, %v), want ping", what, echo, err)
	}
}

// One carrier that opens streams whose requests stop after their first byte
// until the inbound-wide pool is full
// must not get every other carrier's new streams refused: each carrier has
// handshake slots of its own besides the shared pool (SMA-3, SMB-2). The
// whole pool used to be shared, so one authenticated client could refuse
// every user's new streams on the inbound for the stream handshake timeout,
// again and again.
func TestServiceAdmitsAnotherCarrierWhileOneHoldsTheSharedPool(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 16)})
	service.maxPendingHandshakes = 2
	service.streamHandshakeTimeout = 5 * time.Second

	attacker := startAdmissionCarrier(t, service)
	for range defaultCarrierReservedHandshakes + 2 {
		attacker.openHolding(t)
	}
	requireRefusedAtOnce(t, attacker.openHolding(t), "the attacker's stream past its own slots and the full pool")

	victim := startAdmissionCarrier(t, service)
	requireAdmitted(t, victim.openSilent(t), "another carrier's stream while the shared pool is full")
}

// One carrier may keep as many streams waiting for the rest of their request
// as the inbound-wide pool holds, as before carriers had slots of their own.
// The stream past the cap is refused at once, and another carrier is still
// admitted through its own slots. (Streams that sent no data yet take no
// slot: TestServiceKeepsSilentOpensOutOfTheHandshakeSlots.)
func TestServiceLetsOneCarrierWaitForAsManyRequestsAsThePoolHolds(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 16)})
	service.streamHandshakeTimeout = 5 * time.Second

	carrier := startAdmissionCarrier(t, service)
	for range defaultMaxPendingHandshakes {
		carrier.openHolding(t)
	}
	requireRefusedAtOnce(t, carrier.openHolding(t), "the stream past the carrier cap")
	// The server takes a carrier's frames in order, so every earlier
	// stream was admitted or refused before this refusal.
	if pending, _, _, _ := carrierAdmission(service); pending != defaultMaxPendingHandshakes {
		t.Fatalf("pending handshakes of one carrier = %d, want %d", pending, defaultMaxPendingHandshakes)
	}

	other := startAdmissionCarrier(t, service)
	requireAdmitted(t, other.openSilent(t), "another carrier's stream while one carrier is at its cap")
}

// carrierAdmission reports a live carrier's pending handshakes, its reserved
// slots in use and the shared slots held across the service.
func carrierAdmission(service *Service) (pending, reserved, shared int, carriers int) {
	service.lifecycleMu.Lock()
	defer service.lifecycleMu.Unlock()
	for carrier := range service.carriers {
		carrier.admissionMu.Lock()
		pending += carrier.pendingHandshakes
		reserved += carrier.reservedHandshakes
		carrier.admissionMu.Unlock()
		carriers++
	}
	return pending, reserved, len(service.pendingHandshakeSlots()), carriers
}

// waitAdmissionIdle polls the service's own counters until every pending
// handshake has returned its admission. A stream the client closed gives the
// client no signal when the server let it go, so the test reads the counters.
func waitAdmissionIdle(t *testing.T, service *Service, wantCarriers int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		pending, reserved, shared, carriers := carrierAdmission(service)
		if pending == 0 && reserved == 0 && shared == 0 && carriers == wantCarriers {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("admission after every handshake ended: pending %d, reserved %d, shared %d, carriers %d; want 0, 0, 0, %d",
				pending, reserved, shared, carriers, wantCarriers)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Every way a stream handshake ends returns its admission once: a request, a
// malformed request, the client's close, the handshake deadline and the
// carrier's close. A leaked slot shrinks the pool for every later carrier; a
// slot returned twice lifts the bound.
func TestServiceReturnsEveryAdmissionOnce(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 16)})
	service.maxPendingHandshakes = 4
	service.streamHandshakeTimeout = 300 * time.Millisecond

	carrier := startAdmissionCarrier(t, service)
	streams := make([]*localsmux.Stream, 0, defaultCarrierReservedHandshakes+4)
	for range defaultCarrierReservedHandshakes + 4 {
		streams = append(streams, carrier.openHolding(t))
	}
	requireRefusedAtOnce(t, carrier.openHolding(t), "the stream past the carrier's slots and the pool")
	requireHeldAdmitted(t, streams[0], "a reserved stream")
	requireHeldAdmitted(t, streams[len(streams)-1], "a shared stream")
	for _, stream := range []*localsmux.Stream{streams[1], streams[len(streams)-2]} {
		if _, err := stream.Write([]byte{0xff, 0xff}); err != nil {
			t.Fatal(err)
		}
	}
	for _, stream := range []*localsmux.Stream{streams[2], streams[len(streams)-3]} {
		_ = stream.Close()
	}
	// The rest end at the handshake deadline.
	waitAdmissionIdle(t, service, 1)

	// The same bound holds again: no slot leaked and none was returned twice.
	for range defaultCarrierReservedHandshakes + 4 {
		carrier.openHolding(t)
	}
	requireRefusedAtOnce(t, carrier.openHolding(t), "the stream past the bound after the first round")

	waitAdmissionIdle(t, service, 1)
}

// A carrier that closes returns the admissions its pending handshakes hold,
// long before their handshake deadline.
func TestServiceReturnsTheAdmissionsOfAClosedCarrier(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 16)})
	service.maxPendingHandshakes = 4
	service.streamHandshakeTimeout = time.Minute

	stays := startAdmissionCarrier(t, service)
	requireAdmitted(t, stays.openSilent(t), "the carrier that stays")
	closes := startAdmissionCarrier(t, service)
	for range defaultCarrierReservedHandshakes + 4 {
		closes.openHolding(t)
	}
	requireRefusedAtOnce(t, closes.openHolding(t), "the stream past the carrier's slots and the pool")
	_ = closes.session.Close()
	waitAdmissionIdle(t, service, 1)
}

// The H2MUX path shares the carrier slots and the pool: a carrier holding the
// whole pool gets 503, another carrier still gets 200.
func TestServiceAdmitsAnotherH2MuxCarrierWhileOneHoldsTheSharedPool(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 16)})
	service.maxPendingHandshakes = 1
	service.streamHandshakeTimeout = 5 * time.Second

	attacker, closeAttacker := startH2MuxService(t, service, []byte{0, protocolH2MUX})
	defer closeAttacker()
	for range defaultCarrierReservedHandshakes + 1 {
		response, writer := openH2MuxStream(t, attacker)
		defer response.Body.Close()
		defer writer.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("attacker HTTP status = %d, want 200", response.StatusCode)
		}
	}
	refused, refusedWriter := openH2MuxStream(t, attacker)
	defer refused.Body.Close()
	defer refusedWriter.Close()
	if refused.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("attacker HTTP status past its slots and the pool = %d, want 503", refused.StatusCode)
	}

	victim, closeVictim := startH2MuxService(t, service, []byte{0, protocolH2MUX})
	defer closeVictim()
	response, writer := openH2MuxStream(t, victim)
	defer response.Body.Close()
	defer writer.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("another carrier's HTTP status while the pool is full = %d, want 200", response.StatusCode)
	}
}

// testServiceCarrier is the service's record of a carrier, for tests that
// call a stream handler without NewConnection.
func testServiceCarrier(t *testing.T, connection net.Conn) *serviceCarrier {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	carrier := &serviceCarrier{Conn: connection, ctx: ctx, cancel: cancel}
	carrier.handlerCond = sync.NewCond(&carrier.handlerMu)
	return carrier
}

// A stream that sent no data takes no handshake slot: it waits in the
// carrier's session (mplsmux AcceptOnFirstData), so silent opens leave the
// pool to streams whose requests arrive. One still silent at the stream
// handshake timeout is refused with a close, as the handler's deadline
// refused it before (SMB-14).
func TestServiceKeepsSilentOpensOutOfTheHandshakeSlots(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 16)})
	service.maxPendingHandshakes = 1
	service.streamHandshakeTimeout = 300 * time.Millisecond

	carrier := startAdmissionCarrier(t, service)
	silent := make([]*localsmux.Stream, 0, 64)
	for range 64 {
		silent = append(silent, carrier.openSilent(t))
	}
	requireAdmitted(t, carrier.openSilent(t), "a stream after 64 silent opens on its carrier")
	if pending, _, _, _ := carrierAdmission(service); pending != 0 {
		t.Fatalf("pending handshakes = %d with only silent streams left, want 0", pending)
	}

	for i, stream := range silent {
		if err := stream.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("silent stream %d: read (%v), want the server's close (EOF) after the 300 ms handshake timeout", i, err)
		}
	}
	waitAdmissionIdle(t, service, 1)
}

// A stream that waits silently and then sends the first byte of its request
// holds its handshake slot only for what is left of the handshake timeout:
// the deadline counts from the open frame, not from the first data, or a
// client could hold each slot for twice the timeout (SMB-14).
func TestServiceCountsTheHandshakeDeadlineFromTheOpenFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 10 * time.Second
		service := NewService(&echoDispatcher{target: make(chan X.Destination, 4)})
		service.streamHandshakeTimeout = timeout

		carrier := startAdmissionCarrier(t, service)
		opened := time.Now()
		stream := carrier.openSilent(t)
		time.Sleep(timeout * 2 / 3)
		if _, err := stream.Write(admissionRequest(t)[:1]); err != nil {
			t.Fatalf("first byte of the request: %v", err)
		}
		if _, err := stream.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("read: %v, want the server's close (EOF)", err)
		}
		if elapsed := time.Since(opened); elapsed != timeout {
			t.Fatalf("the server closed the stream %v after its open frame, want %v", elapsed, timeout)
		}
	})
}
