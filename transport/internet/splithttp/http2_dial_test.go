package splithttp

import (
	"context"
	"io"
	stdnet "net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xhttp2 "github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// While a TLS handshake hangs, for example because a censor drops the flow
// after the ClientHello, the HTTP/2 client must wait on its one pending dial:
// a dial per waiting request defeats xmux.maxConnections and produces the
// connection burst censors block on (XTLS/Xray-core#6797). The client's ALPN
// negotiation dials once for every request waiting on it.
func TestHTTP2ClientSharesOneDialWhileHandshakeHangs(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	var held sync.WaitGroup
	var heldConns sync.Map
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			heldConns.Store(conn, struct{}{})
			held.Go(func() {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn) // read the ClientHello, never answer
			})
		}
	}()
	// Dials made for net/http's late binding are not bound to the request
	// context, so the server ends the hung handshakes itself.
	t.Cleanup(func() {
		_ = listener.Close()
		<-acceptDone
		heldConns.Range(func(conn, _ any) bool {
			_ = conn.(stdnet.Conn).Close()
			return true
		})
		held.Wait()
	})

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: &Config{},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "localhost", Fingerprint: "chrome"},
	}
	port := listener.Addr().(*stdnet.TCPAddr).Port
	client := createHTTPClient(context.Background(), net.TCPDestination(net.LocalHostIP, net.Port(port)), streamSettings, nil).(*DefaultDialerClient)
	// Several ALPN protocols: the client takes the one the server picks, h2.
	if _, ok := client.client.Transport.(*xhttp2.ALPNTransport); !ok {
		t.Fatalf("XHTTP client transport is %T, want ALPN negotiation", client.client.Transport)
	}

	const requests = 16
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var waiting sync.WaitGroup
	for range requests {
		waiting.Go(func() {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil)
			if err != nil {
				t.Error(err)
				return
			}
			if response, err := client.client.Do(request); err == nil {
				_ = response.Body.Close()
			}
		})
	}
	waiting.Wait()

	if dials := accepted.Load(); dials != 1 {
		t.Fatalf("%d requests waiting on a hung TLS handshake opened %d TCP connections, want 1 (XTLS/Xray-core#6797: common/http2, like x/net since v0.60.0, shares one dial)", requests, dials)
	}
}
