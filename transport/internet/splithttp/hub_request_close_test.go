package splithttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/testing/servers/udp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// The worker serves a connection inline, so addConn returns only once the
// session is over. A GET that ends while addConn still runs must close the
// connection itself, or a read of the upload queue waits forever.
func TestSplitHTTPGetClosesConnWhenRequestContextEnds(t *testing.T) {
	config := &Config{Path: "/sh", XPaddingBytes: &RangeConfig{From: 1, To: 1}}
	readErr := make(chan error, 1)
	reading := make(chan struct{})
	handler := &requestHandler{
		config:    config,
		path:      config.GetNormalizedPath(),
		sessionMu: new(sync.Mutex),
		ln: &Listener{
			ctx:    context.Background(),
			config: config,
			addConn: func(_ context.Context, conn stat.Connection) {
				close(reading)
				// Reads as mux.ServerWorker.run does: blocks until a read fails.
				_, err := conn.Read(make([]byte, 2))
				readErr <- err
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "https://example.com/sh/session-1?x_padding=X", nil).WithContext(ctx)

	served := make(chan struct{})
	go func() {
		handler.ServeHTTP(httptest.NewRecorder(), request)
		close(served)
	}()

	select {
	case <-reading:
	case <-time.After(2 * time.Second):
		t.Fatal("addConn was not called for the GET request")
	}
	select {
	case err := <-readErr:
		t.Fatalf("Read returned before the GET request ended: %v", err)
	case <-served:
		t.Fatal("ServeHTTP returned before the GET request ended")
	case <-time.After(100 * time.Millisecond):
	}
	// The client, or a proxy in front of the server, ends the GET.
	cancel()

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Read returned nil error after the GET request ended")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read on the upload queue is still blocked after the GET request ended")
	}
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeHTTP did not return after the GET request ended")
	}
	if _, ok := handler.sessions.Load("session-1"); ok {
		t.Fatal("session was not removed after the GET request ended")
	}
}

// A stream-one connection reads the body of the request it answers. Only the
// return of ServeHTTP wakes a read of it that waits for the client, so Close
// must make ServeHTTP return while addConn still runs: a SMUX server, for
// one, returns only after its reader has (docs/FORK.md).
func TestStreamOneCloseEndsAReadThatWaitsForTheClient(t *testing.T) {
	certificate, certificateHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	for _, alpn := range []string{"http/1.1", "h2", "h3"} {
		t.Run(alpn, func(t *testing.T) {
			settings := &internet.MemoryStreamConfig{
				ProtocolName:     "xhttp",
				ProtocolSettings: &Config{Path: "/sh", Mode: "stream-one"},
				SecurityType:     "tls",
				SecuritySettings: &tls.Config{
					ServerName:           "localhost",
					Certificate:          []*tls.Certificate{tls.ParseCertificate(certificate)},
					PinnedPeerCertSha256: [][]byte{certificateHash[:]},
					NextProtocol:         []string{alpn},
				},
			}
			port := tcp.PickPort()
			if alpn == "h3" {
				port = udp.PickPort()
			}
			accepted := make(chan stat.Connection, 1)
			reads := make(chan error, 1)
			listener, err := ListenXH(context.Background(), net.LocalHostIP, port, settings, func(_ context.Context, conn stat.Connection) {
				accepted <- conn
				for {
					_, err := conn.Read(make([]byte, 1))
					reads <- err
					if err != nil {
						return
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			awaitRead := func() error {
				t.Helper()
				select {
				case err := <-reads:
					return err
				case <-time.After(5 * time.Second):
					t.Fatal("the server's read is still blocked")
					return nil
				}
			}

			dialer, err := NewDialer(context.Background(), settings)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = common.Close(dialer) })
			client, err := dialer.Dial(context.Background(), net.TCPDestination(net.LocalHostIP, port))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			if _, err := client.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if err := awaitRead(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-reads:
				t.Fatalf("the server's read ended before Close: %v", err)
			case <-time.After(50 * time.Millisecond):
			}

			if err := (<-accepted).Close(); err != nil {
				t.Fatal(err)
			}
			if err := awaitRead(); err == nil {
				t.Fatal("the server's read succeeded after Close")
			}
			// A clean end of the response, not a reset.
			if _, err := client.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("the client read %v, want io.EOF", err)
			}
		})
	}
}
