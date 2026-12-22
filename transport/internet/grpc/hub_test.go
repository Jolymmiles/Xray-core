package grpc

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/filter"
	"github.com/xtls/xray-core/transport/internet/stat"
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
		masks []internet.TCPMask
	}{
		{"no filter", nil},
		{"filtered", []internet.TCPMask{&filter.Config{AllowedSourceIps: rules}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := Listen(context.Background(), net.LocalHostIP, tcp.PickPort(), &internet.MemoryStreamConfig{
				ProtocolName:     "grpc",
				ProtocolSettings: &Config{ServiceName: "service"},
				FinalMask:        internet.NewFinalMask(tc.masks, nil, &internet.SocketConfig{AcceptProxyProtocol: true}),
			}, func(context.Context, stat.Connection) {})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			dial := func() stdnet.Conn {
				conn, err := stdnet.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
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
