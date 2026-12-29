package internet

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// Behind a PROXY header the payload that came with it waits in the connection,
// not in its socket: a reader that goes to the socket at once loses it.
func TestReaderBehindProxyProtocol(t *testing.T) {
	const header, payload = "PROXY TCP4 198.51.100.7 203.0.113.1 12345 443\r\n", "hello"
	for _, tc := range []struct {
		name string
		// before is what happens before the payload is read
		before func(t *testing.T, server net.Conn, reader buf.Reader, send func(string))
	}{
		{"header first", func(_ *testing.T, _ net.Conn, _ buf.Reader, send func(string)) {
			send(header + payload)
		}},
		{"address asked", func(t *testing.T, server net.Conn, _ buf.Reader, send func(string)) {
			send(header + payload) // as the inbound worker does
			if got := server.RemoteAddr().String(); got != "198.51.100.7:12345" {
				t.Fatal("source ", got)
			}
		}},
		{"deadline passed", func(t *testing.T, server net.Conn, reader buf.Reader, send func(string)) {
			send(header)
			server.RemoteAddr()
			if err := server.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := reader.ReadMultiBuffer(); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			send(payload)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := new(DefaultListener).Listen(context.Background(), &net.TCPAddr{IP: net.IP{127, 0, 0, 1}}, &SocketConfig{AcceptProxyProtocol: true})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			client, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := CapturePhysicalPeerListener(l).Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			reader := buf.NewReader(server)
			send := func(s string) {
				if _, err := io.WriteString(client, s); err != nil {
					t.Fatal(err)
				}
			}
			tc.before(t, server, reader, send)
			for _, want := range []string{payload, "more"} {
				mb, err := reader.ReadMultiBuffer()
				if err != nil || mb.String() != want {
					t.Fatalf("read %q and %v, want %q", mb.String(), err, want)
				}
				buf.ReleaseMulti(mb)
				send("more")
			}
		})
	}
}
