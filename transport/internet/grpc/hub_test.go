package grpc

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/filter"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// A server that reads a connection's address in its accept loop waits there for
// the connection's PROXY header. A connection that sent nothing held up all
// others for 10 s.
func TestListenerServesPastASilentProxiedConnection(t *testing.T) {
	rules, err := geodata.ParseIPRules([]string{"198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		unix  bool
		masks []internet.TCPMask
	}{
		{"no filter", false, nil},
		{"filtered", false, []internet.TCPMask{&filter.Config{AllowedSourceIps: rules}}},
		{"abstract Unix socket", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address, port, network := net.LocalHostIP, tcp.PickPort(), "tcp"
			if tc.unix {
				if runtime.GOOS != "linux" {
					t.Skip("abstract Unix sockets are Linux only")
				}
				address, port, network = net.DomainAddress(fmt.Sprintf("@xray-grpc-test-%d", os.Getpid())), 0, "unix"
			}
			listener, err := Listen(context.Background(), address, port, &internet.MemoryStreamConfig{
				ProtocolName:     "grpc",
				ProtocolSettings: &Config{ServiceName: "service"},
				FinalMask:        internet.NewFinalMask(tc.masks, nil, &internet.SocketConfig{AcceptProxyProtocol: true}),
			}, func(context.Context, stat.Connection) {})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			dial := func() stdnet.Conn {
				conn, err := stdnet.DialTimeout(network, listener.Addr().String(), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second)) // half of the header's timeout
				return conn
			}
			dial() // silent
			client := dial()
			emptySettings := "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
			if tc.unix {
				// A health check of the reverse proxy names no source, and the
				// socket has no address either.
				check := dial()
				_, _ = io.WriteString(check, "PROXY UNKNOWN\r\n")
			}
			if _, err := io.WriteString(client, "PROXY TCP4 198.51.100.7 203.0.113.1 1234 443\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+emptySettings); err != nil {
				t.Fatal(err)
			}
			frame := make([]byte, 9)
			if _, err := io.ReadFull(client, frame); err != nil || frame[3] != 4 {
				t.Fatalf("the server's first frame = %x, %v; want SETTINGS", frame, err)
			}
		})
	}
}

// Close must wake a read that waits for the client and end the RPC while the
// handler still runs: a SMUX server, for one, returns only after its reader has
// (docs/FORK.md).
func TestServerCloseEndsAReadThatWaitsForTheClient(t *testing.T) {
	for name, multiMode := range map[string]bool{"Tun": false, "TunMulti": true} {
		t.Run(name, func(t *testing.T) {
			type serverStream struct {
				conn stat.Connection
				read chan error
			}
			accepted := make(chan serverStream, 1)
			settings := &internet.MemoryStreamConfig{
				ProtocolName:     "grpc",
				ProtocolSettings: &Config{ServiceName: "close", MultiMode: multiMode},
			}
			port := tcp.PickPort()
			listener, err := Listen(context.Background(), net.LocalHostIP, port, settings, func(_ context.Context, conn stat.Connection) {
				stream := serverStream{conn, make(chan error, 1)}
				accepted <- stream
				for {
					_, err := conn.Read(make([]byte, 1))
					stream.read <- err
					if err != nil {
						return
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			dialer, err := NewDialer(context.Background(), settings)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = common.Close(dialer) })

			awaitRead := func(stream serverStream) error {
				t.Helper()
				select {
				case err := <-stream.read:
					return err
				case <-time.After(5 * time.Second):
					t.Fatal("the server's read is still blocked")
					return nil
				}
			}
			// Both streams share one HTTP/2 connection.
			open := func() (stat.Connection, serverStream) {
				t.Helper()
				client, err := dialer.Dial(context.Background(), net.TCPDestination(net.LocalHostIP, port))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = client.Close() })
				if _, err := client.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				stream := <-accepted
				if err := awaitRead(stream); err != nil {
					t.Fatal(err)
				}
				return client, stream
			}
			client, stream := open()
			otherClient, otherStream := open()

			select {
			case err := <-stream.read:
				t.Fatalf("the server's read ended before Close: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			if err := stream.conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := awaitRead(stream); err == nil {
				t.Fatal("the server's read succeeded after Close")
			}
			// A clean end: the trailers carry status OK.
			if _, err := client.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("the client read %v, want io.EOF", err)
			}

			if _, err := otherClient.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if err := awaitRead(otherStream); err != nil {
				t.Fatalf("the other stream of the connection ended: %v", err)
			}
		})
	}
}

// A connection keeps its physical peer and the source of its PROXY header
// after a trusted X-Forwarded-For has replaced its address: online counting
// reads them (docs/FORK.md).
func TestServerConnectionKeepsItsPeers(t *testing.T) {
	for name, trusted := range map[string]bool{"trusted": true, "untrusted": false} {
		t.Run(name, func(t *testing.T) {
			type peers struct{ effective, physical, accepted string }
			got := make(chan peers, 1)
			socket := &internet.SocketConfig{AcceptProxyProtocol: true}
			want := peers{"198.51.100.7:1234", "127.0.0.1:", "198.51.100.7"}
			if trusted {
				socket.TrustedXForwardedFor = []string{"X-Forwarded-For"}
				want.effective = "203.0.113.99:0"
			}
			port := tcp.PickPort()
			listener, err := Listen(context.Background(), net.LocalHostIP, port, &internet.MemoryStreamConfig{
				ProtocolName:     "grpc",
				ProtocolSettings: &Config{ServiceName: "service"},
				FinalMask:        internet.NewFinalMask(nil, nil, socket),
			}, func(_ context.Context, conn stat.Connection) {
				p := peers{effective: conn.RemoteAddr().String()}
				if peer, ok := net.PhysicalPeer(conn); ok {
					p.physical = peer.String()
				}
				if peer, ok := net.AcceptedProxyPeer(conn); ok {
					p.accepted = peer.String()
				}
				got <- p
				_ = conn.Close()
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })

			transport := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, address string, _ *gotls.Config) (stdnet.Conn, error) {
				conn, err := new(stdnet.Dialer).DialContext(ctx, network, address)
				if err == nil {
					_, err = io.WriteString(conn, "PROXY TCP4 198.51.100.7 203.0.113.1 1234 443\r\n")
				}
				return conn, err
			}}
			t.Cleanup(transport.CloseIdleConnections)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+listener.Addr().String()+"/service/Tun", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/grpc")
			request.Header.Set("X-Forwarded-For", "203.0.113.99, 192.0.2.1")
			response, err := transport.RoundTrip(request)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			p := <-got
			if p.effective != want.effective || !strings.HasPrefix(p.physical, want.physical) || p.accepted != want.accepted {
				t.Fatalf("peers = %+v, want %+v", p, want)
			}
		})
	}
}
