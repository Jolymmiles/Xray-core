package grpc

import (
	"context"
	"fmt"
	"io"
	stdnet "net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/filter"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// The gRPC server reads each connection's address in its accept loop, and that
// waits for the connection's PROXY header. A connection that sent nothing held
// up all others for 10 s.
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

// A health check of a reverse proxy names no source (PROXY UNKNOWN), and the
// peer of an abstract Unix socket has no address either. The stream gets the
// socket's address, not none: an inbound reads its source from it, and
// DestinationFromAddr ended the process on a nil address.
func TestProxyUnknownOnAnAbstractUnixSocketKeepsAnAddress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("abstract Unix sockets are Linux only")
	}
	address := net.DomainAddress(fmt.Sprintf("@xray-grpc-unknown-%d", os.Getpid()))
	remote := make(chan net.Addr, 1)
	listener, err := Listen(context.Background(), address, 0, &internet.MemoryStreamConfig{
		ProtocolName:     "grpc",
		ProtocolSettings: &Config{ServiceName: "service"},
		FinalMask:        internet.NewFinalMask(nil, nil, &internet.SocketConfig{AcceptProxyProtocol: true}),
	}, func(_ context.Context, conn stat.Connection) {
		remote <- conn.RemoteAddr()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	path := listener.Addr().String()
	client, err := grpc.NewClient("passthrough:///unknown",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (stdnet.Conn, error) {
			conn, err := (&stdnet.Dialer{}).DialContext(ctx, "unix", path)
			if err != nil {
				return nil, err
			}
			if _, err := io.WriteString(conn, "PROXY UNKNOWN\r\n"); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tun, err := encoding.NewGRPCServiceClient(client).(encoding.GRPCServiceClientX).TunCustomName(ctx, "service", "Tun")
	if err != nil {
		t.Fatal(err)
	}
	if err := tun.Send(&encoding.Hunk{Data: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	select {
	case addr := <-remote:
		if addr == nil {
			t.Fatal("the stream has no remote address")
		}
		if destination := net.DestinationFromAddr(addr); destination.Network != net.Network_UNIX {
			t.Fatalf("the stream's source is %v, want the Unix socket", destination)
		}
	case <-ctx.Done():
		t.Fatal("no stream reached the handler")
	}
}

// Only the end of the RPC wakes a Recv that waits for the client, so Close
// must end the RPC while the handler still runs: a SMUX server, for one,
// returns only after its reader has (docs/FORK.md).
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
				var stream serverStream
				select {
				case stream = <-accepted:
				case <-time.After(5 * time.Second):
					t.Fatal("the server took no stream")
				}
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
