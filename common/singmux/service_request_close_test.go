package singmux

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

// requestThenCloseDispatcher reads a dispatched link to its end and reports
// what it read; a reply then fails, since the peer closed the stream.
type requestThenCloseDispatcher struct {
	*echoDispatcher
	received chan string
}

func (d *requestThenCloseDispatcher) DispatchLink(_ context.Context, destination X.Destination, link *transport.Link) error {
	d.target <- destination
	var received bytes.Buffer
	for {
		buffers, err := link.Reader.ReadMultiBuffer()
		for _, buffer := range buffers {
			received.Write(buffer.Bytes())
		}
		buf.ReleaseMulti(buffers)
		if err != nil {
			d.received <- received.String() + " then " + err.Error()
			return nil
		}
	}
}

func rawSMUXFrame(command byte, streamID uint32, payload []byte) []byte {
	frame := []byte{1, command, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(frame[2:4], uint16(len(payload)))
	binary.LittleEndian.PutUint32(frame[4:8], streamID)
	return append(frame, payload...)
}

// A client that half-closes right after its first write sends the stream
// request, its data and the close frame back to back; Mihomo and sing-box
// clients do so, and an Xray client does without logical half-close. The
// server read the request, and its status write failed when the close frame
// had been read first: the stream ended without a dispatch, and the data the
// client sent before closing was lost. Whether it was depended on timing. A
// connection without mux delivers that data, and so must a stream.
func TestServiceDispatchesAStreamClosedRightAfterItsRequest(t *testing.T) {
	destination := X.TCPDestination(X.ParseAddress("127.0.0.1"), 8443)
	var request bytes.Buffer
	if err := writeStreamRequest(&request, 0, destination); err != nil {
		t.Fatal(err)
	}
	request.WriteString("request")
	var frames []byte
	frames = append(frames, rawSMUXFrame(0, 3, nil)...)
	frames = append(frames, rawSMUXFrame(2, 3, request.Bytes())...)
	frames = append(frames, rawSMUXFrame(1, 3, nil)...)

	const attempts = 20
	lost := 0
	for attempt := range attempts {
		dispatcher := &requestThenCloseDispatcher{
			echoDispatcher: &echoDispatcher{target: make(chan X.Destination, 1)},
			received:       make(chan string, 1),
		}
		service := NewService(dispatcher)
		service.streamHandshakeTimeout = time.Second
		clientConn, serverConn := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		served := make(chan struct{})
		go func() {
			defer close(served)
			_ = service.NewConnection(ctx, serverConn)
		}()
		drained := make(chan struct{})
		go func() {
			defer close(drained)
			_, _ = io.Copy(io.Discard, clientConn)
		}()
		if err := writeCarrierRequest(clientConn, protocolSMUX, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := clientConn.Write(frames); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-dispatcher.received:
			if got != "request then EOF" {
				t.Errorf("attempt %d: the dispatched link read %q, want the request then EOF", attempt+1, got)
			}
		case <-time.After(time.Second):
			lost++
		}
		cancel()
		_ = clientConn.Close()
		select {
		case <-served:
		case <-time.After(2 * time.Second):
			t.Fatal("NewConnection did not return after the carrier closed")
		}
		<-drained
	}
	if lost != 0 {
		t.Fatalf("%d of %d streams closed right after their request were never dispatched", lost, attempts)
	}
}
