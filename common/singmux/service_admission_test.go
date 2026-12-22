package singmux

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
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

// openSilent opens a stream that sends no request, so that it holds its
// admission until the stream handshake deadline.
func (c *admissionCarrier) openSilent(t *testing.T) *localsmux.Stream {
	t.Helper()
	stream, err := c.session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	c.streams = append(c.streams, stream)
	return stream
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

// requireAdmitted sends a request on the stream and checks that the server
// answers it with status 0 and an echo.
func requireAdmitted(t *testing.T, stream *localsmux.Stream, what string) {
	t.Helper()
	if err := writeStreamRequest(stream, 0, X.TCPDestination(X.DomainAddress("example.com"), 443)); err != nil {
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

// One carrier that opens silent streams until the inbound-wide pool is full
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
		attacker.openSilent(t)
	}
	requireRefusedAtOnce(t, attacker.openSilent(t), "the attacker's stream past its own slots and the full pool")

	victim := startAdmissionCarrier(t, service)
	requireAdmitted(t, victim.openSilent(t), "another carrier's stream while the shared pool is full")
}

// One carrier may keep as many streams waiting for their request as the
// inbound-wide pool holds, as before carriers had slots of their own: a
// client that opens many streams at once sends their open frames ahead of
// their requests. A stress burst of 512 streams on one carrier failed with a
// cap of 128. The stream past the cap is refused at once, and another
// carrier is still admitted through its own slots.
func TestServiceLetsOneCarrierWaitForAsManyRequestsAsThePoolHolds(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 16)})
	service.streamHandshakeTimeout = 5 * time.Second

	carrier := startAdmissionCarrier(t, service)
	for range defaultMaxPendingHandshakes {
		carrier.openSilent(t)
	}
	requireRefusedAtOnce(t, carrier.openSilent(t), "the stream past the carrier cap")
	// The server takes a carrier's open frames in order, so every earlier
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
		streams = append(streams, carrier.openSilent(t))
	}
	requireRefusedAtOnce(t, carrier.openSilent(t), "the stream past the carrier's slots and the pool")
	requireAdmitted(t, streams[0], "a reserved stream")
	requireAdmitted(t, streams[len(streams)-1], "a shared stream")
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
		carrier.openSilent(t)
	}
	requireRefusedAtOnce(t, carrier.openSilent(t), "the stream past the bound after the first round")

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
		closes.openSilent(t)
	}
	requireRefusedAtOnce(t, closes.openSilent(t), "the stream past the carrier's slots and the pool")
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
