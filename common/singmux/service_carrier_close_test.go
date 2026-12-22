package singmux

import (
	"net"
	"testing"
	"time"

	X "github.com/xtls/xray-core/common/net"
	localsmux "github.com/xtls/xray-core/common/singmux/internal/mplsmux"
)

// A stream the peer closed after its request is dispatched; a stream whose
// carrier ended before the status is not. Both end the status write with
// io.EOF, and the server used to dispatch the second one too, on a carrier
// that is gone.
func TestServiceStreamHandshakeOnAClosedCarrier(t *testing.T) {
	for _, test := range []struct {
		name         string
		end          func(client *localsmux.Session, stream *localsmux.Stream) error
		wantDispatch bool
	}{
		{"stream closed", func(_ *localsmux.Session, stream *localsmux.Stream) error { return stream.Close() }, true},
		{"carrier closed", func(client *localsmux.Session, _ *localsmux.Stream) error { return client.Close() }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			config := localsmux.DefaultConfig()
			config.KeepAliveDisabled = true
			client, err := localsmux.Client(clientConn, config)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := localsmux.Server(serverConn, config)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			stream, err := client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			destination := X.TCPDestination(X.ParseAddress("127.0.0.1"), 8443)
			if err := writeStreamRequest(stream, 0, destination); err != nil {
				t.Fatal(err)
			}
			accepted, err := server.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			defer accepted.Close()
			if err := test.end(client, stream); err != nil {
				t.Fatal(err)
			}
			if test.wantDispatch {
				// The read loop handles frames in order: once it accepted
				// a second stream, it has seen the close.
				if _, err := client.OpenStream(); err != nil {
					t.Fatal(err)
				}
				if _, err := server.AcceptStream(); err != nil {
					t.Fatal(err)
				}
			} else {
				select {
				case <-server.CloseChan():
				case <-time.After(2 * time.Second):
					t.Fatal("the server session did not end with its carrier")
				}
			}
			service := NewService(&echoDispatcher{target: make(chan X.Destination, 1)})
			defer service.Close()
			_, got, err := service.handshakeStream(t.Context(), accepted)
			if test.wantDispatch && (err != nil || got != destination) {
				t.Fatalf("handshakeStream = (%v, %v), want %v", got, err, destination)
			}
			if !test.wantDispatch && err == nil {
				t.Fatal("handshakeStream accepted a stream whose carrier ended")
			}
		})
	}
}
