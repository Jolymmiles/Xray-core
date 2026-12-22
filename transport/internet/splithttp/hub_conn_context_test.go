package splithttp_test

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// With sockopt receiveOriginalDestAddress the XHTTP server sets its own
// ConnContext, to capture each connection's original destination. Upstream's
// replaced the fork's, which captures the connection's physical peer, so no
// session on such a listener had a physical peer. The server now composes
// both (docs/FORK.md).
func TestXHTTPKeepsThePhysicalPeerWithOriginalDestination(t *testing.T) {
	listenPort := tcp.PickPort()
	physicalPeer := make(chan string, 1)
	listen, err := splithttp.ListenXH(context.Background(), net.LocalHostIP, listenPort, &internet.MemoryStreamConfig{
		ProtocolName:     "xhttp",
		ProtocolSettings: &splithttp.Config{Path: "sh"},
		FinalMask: internet.FinalMask{
			SocketSettings: &internet.SocketConfig{ReceiveOriginalDestAddress: true},
		},
	}, func(_ context.Context, conn stat.Connection) {
		defer conn.Close()
		if peer, ok := net.PhysicalPeer(conn); ok {
			physicalPeer <- peer.String()
		} else {
			physicalPeer <- ""
		}
		_, _ = conn.Write([]byte("ok"))
		_, _ = io.Copy(io.Discard, conn)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listen.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialer, err := splithttp.NewDialer(context.Background(), &internet.MemoryStreamConfig{
		ProtocolName:     "xhttp",
		ProtocolSettings: &splithttp.Config{Path: "sh"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = common.Close(dialer) })
	conn, err := dialer.Dial(ctx, net.TCPDestination(net.LocalHostIP, listenPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-physicalPeer:
		if !strings.HasPrefix(got, "127.0.0.1:") {
			t.Fatalf("physical peer = %q, want the loopback socket peer", got)
		}
	case <-ctx.Done():
		t.Fatal("the session never reached the handler")
	}
}
