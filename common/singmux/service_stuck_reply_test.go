package singmux

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	X "github.com/xtls/xray-core/common/net"
)

// When a stream's dispatch ends while its reply waits for a carrier that the
// client does not read, the stream's handler returns, on SMUX as on H2MUX. It
// used to wait for the reply, past the outbound's idle timeout.
func TestSMUXStreamEndsWhenItsDispatchEndsWithAStuckReply(t *testing.T) {
	dispatcher := &stuckResponseDispatcher{release: make(chan struct{})}
	service := NewService(dispatcher)
	clientConn, serverConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- service.NewConnection(ctx, serverConn) }()
	t.Cleanup(func() {
		cancel()
		_ = clientConn.Close()
		select {
		case <-served:
		case <-time.After(2 * time.Second):
			t.Error("the service did not stop after its carrier closed")
		}
		_ = service.Close()
	})

	_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeCarrierRequest(clientConn, protocolSMUX, nil); err != nil {
		t.Fatal(err)
	}
	var request bytes.Buffer
	if err := writeStreamRequest(&request, 0, X.TCPDestination(X.DomainAddress("example.com"), 443)); err != nil {
		t.Fatal(err)
	}
	if _, err := clientConn.Write(append(rawSMUXFrame(0, 3, nil), rawSMUXFrame(2, 3, request.Bytes())...)); err != nil {
		t.Fatal(err)
	}
	// The status frame and one byte of the reply's frame: the carrier writer
	// is then parked in the rest of that frame, and the reply waits for it.
	if _, err := io.ReadFull(clientConn, make([]byte, 8+1+1)); err != nil {
		t.Fatal(err)
	}

	service.lifecycleMu.Lock()
	var carrier *serviceCarrier
	for admitted := range service.carriers {
		carrier = admitted
	}
	service.lifecycleMu.Unlock()
	close(dispatcher.release)
	finished := make(chan struct{})
	go func() {
		carrier.waitHandlers()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Error("the stream's handler outlived its dispatch by 2 s")
	}
}
