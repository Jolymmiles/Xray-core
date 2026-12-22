package singmux

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"

	X "github.com/xtls/xray-core/common/net"
)

// unaddressedDatagram is a datagram of a UDP stream without per-packet
// addressing: a length and the payload, no destination.
var unaddressedDatagram = []byte{0, 4, 'd', 'n', 's', '!'}

// A UDP stream without flag bit 1 frames its datagrams without their
// destination: each is a length and the payload, and goes to the stream's
// destination. sing-box v1.14.10 and v1.15.0-beta.4 open such a stream for a
// UDP dial of their own through the mux, a DNS server whose detour is the mux
// outbound for one. The server serves it and answers each datagram the same
// way, without its source; before, it read the first length bytes as an
// address family and ended the stream (SMB-3). A sibling stream with
// per-packet addressing on the same carrier works as before.
func TestServiceServesAUDPStreamWithoutPerPacketAddressing(t *testing.T) {
	destination := X.UDPDestination(X.IPAddress([]byte{8, 8, 8, 8}), 53)

	t.Run("smux", func(t *testing.T) {
		dispatcher := &echoDispatcher{target: make(chan X.Destination, 2)}
		carrier := startAdmissionCarrier(t, NewService(dispatcher))

		unaddressed := carrier.openSilent(t)
		_ = unaddressed.SetDeadline(time.Now().Add(5 * time.Second))
		requireUnaddressedUDPEcho(t, unaddressed, unaddressed, destination)

		sibling := carrier.openSilent(t)
		_ = sibling.SetDeadline(time.Now().Add(5 * time.Second))
		requireAddressedUDPEcho(t, sibling, sibling, destination)
		requireDispatches(t, dispatcher, destination, 2)
	})

	t.Run("h2mux", func(t *testing.T) {
		dispatcher := &echoDispatcher{target: make(chan X.Destination, 2)}
		client, closeCarrier := startH2MuxService(t, NewService(dispatcher), []byte{0, 2})
		defer closeCarrier()

		response, bodyWriter := openH2MuxStream(t, client)
		defer response.Body.Close()
		defer bodyWriter.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("HTTP status = %d, want 200", response.StatusCode)
		}
		requireUnaddressedUDPEcho(t, response.Body, bodyWriter, destination)

		siblingResponse, siblingWriter := openH2MuxStream(t, client)
		defer siblingResponse.Body.Close()
		defer siblingWriter.Close()
		requireAddressedUDPEcho(t, siblingResponse.Body, siblingWriter, destination)
		requireDispatches(t, dispatcher, destination, 2)
	})
}

// requireUnaddressedUDPEcho opens a UDP stream without per-packet addressing,
// as sing-box's own UDP dials do, and requires its two datagrams back, each as
// a length and the payload.
func requireUnaddressedUDPEcho(t *testing.T, reader io.Reader, writer io.Writer, destination X.Destination) {
	t.Helper()
	request := new(bytes.Buffer)
	if err := writeStreamRequest(request, streamFlagUDP, destination); err != nil {
		t.Fatal(err)
	}
	request.Write(unaddressedDatagram)
	request.Write([]byte{0, 0}) // an empty datagram
	if _, err := writer.Write(request.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := readStreamResponse(reader); err != nil {
		t.Fatalf("stream response: %v, want status 0", err)
	}
	for _, want := range [][]byte{unaddressedDatagram, {0, 0}} {
		got := make([]byte, len(want))
		if _, err := io.ReadFull(reader, got); err != nil {
			t.Fatalf("reply %x: %v", want, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("reply %x, want %x: a length and the payload, without a source", got, want)
		}
	}
}

// requireDispatches requires that the server dispatched n UDP streams to
// destination.
func requireDispatches(t *testing.T, dispatcher *echoDispatcher, destination X.Destination, n int) {
	t.Helper()
	for range n {
		select {
		case got := <-dispatcher.target:
			if got.Network != X.Network_UDP || got.Address.String() != destination.Address.String() || got.Port != destination.Port {
				t.Fatalf("dispatched %v, want %v", got, destination)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("fewer than %d streams were dispatched", n)
		}
	}
}

// requireAddressedUDPEcho opens a UDP stream with per-packet addressing and
// requires one datagram to come back from destination.
func requireAddressedUDPEcho(t *testing.T, reader io.Reader, writer io.Writer, destination X.Destination) {
	t.Helper()
	request := new(bytes.Buffer)
	if err := writeStreamRequest(request, streamFlagUDP|streamFlagPacketAddr, destination); err != nil {
		t.Fatal(err)
	}
	if err := writePacket(request, destination, []byte("query")); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(request.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := readStreamResponse(reader); err != nil {
		t.Fatalf("sibling stream: %v, want status 0", err)
	}
	from, payload, err := readPacket(reader)
	if err != nil {
		t.Fatalf("sibling stream: %v, want its datagram back", err)
	}
	if string(payload) != "query" || from.Address.String() != destination.Address.String() || from.Port != destination.Port {
		t.Fatalf("sibling stream echoed %q from %v, want %q from %v", payload, from, "query", destination)
	}
}
