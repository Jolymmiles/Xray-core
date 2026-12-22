package singmux

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/session"
	localsmux "github.com/xtls/xray-core/common/singmux/internal/mplsmux"
)

// A stream whose handshake failed ends at once also when the client does not
// read the carrier. Its slot is free by then: a handler that waited for the
// carrier to take the close frame, for up to 30 s, let a client that sends
// malformed requests hold any number of them.
func TestFailedStreamHandshakeDoesNotWaitForTheCarrier(t *testing.T) {
	for _, test := range []struct {
		name    string
		request []byte
	}{
		{"malformed request", []byte{0xff, 0xff, 0xff}},
		{"no request before the deadline", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := NewService(&echoDispatcher{})
			service.streamHandshakeTimeout = 50 * time.Millisecond
			clientConn, serverConn := net.Pipe()
			config := localsmux.DefaultConfig()
			config.KeepAliveDisabled = true
			server, err := localsmux.Server(serverConn, config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = clientConn.Close()
				_ = server.Close()
				_ = service.Close()
			})
			_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
			frames := rawSMUXFrame(0, 3, nil)
			if test.request != nil {
				frames = append(frames, rawSMUXFrame(2, 3, test.request)...)
			}
			if _, err := clientConn.Write(frames); err != nil {
				t.Fatal(err)
			}
			stream, err := server.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			carrier := &serviceCarrier{}
			slot, admitted := service.admitStream(carrier)
			if !admitted {
				t.Fatal("the stream was not admitted")
			}
			handled := make(chan struct{})
			go func() {
				service.handleStream(t.Context(), stream, slot, nil, session.PresenceScope{})
				close(handled)
			}()
			select {
			case <-handled:
			case <-time.After(2 * time.Second):
				t.Fatal("the handler waited for a carrier that nobody reads")
			}
			if carrier.pendingHandshakes != 0 {
				t.Fatalf("pending handshakes = %d after the handler returned, want 0", carrier.pendingHandshakes)
			}
			got := make([]byte, 8)
			if _, err := io.ReadFull(clientConn, got); err != nil {
				t.Fatal(err)
			}
			if want := rawSMUXFrame(1, 3, nil); string(got) != string(want) {
				t.Fatalf("the client read frame %x, want the close frame %x", got, want)
			}
		})
	}
}
