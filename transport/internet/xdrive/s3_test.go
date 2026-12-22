package xdrive

import (
	"context"
	gotls "crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

// oneConnListener hands out one connection.
type oneConnListener chan net.Conn

func (l oneConnListener) Accept() (net.Conn, error) {
	if conn, ok := <-l; ok {
		return conn, nil
	}
	return nil, net.ErrClosed
}
func (l oneConnListener) Close() error   { return nil }
func (l oneConnListener) Addr() net.Addr { return placeholderAddr }

// h2Conn is a plain connection that a transport takes for one with TLS and h2.
type h2Conn struct{ net.Conn }

func (h2Conn) ConnectionState() gotls.ConnectionState {
	return gotls.ConnectionState{HandshakeComplete: true, NegotiatedProtocol: "h2"}
}

// A connection can die without a sign. Its unanswered PING ends it a minute
// later, and the requests on it must go out again: a WAL reader ends the whole
// session with the first error of its storage.
func TestS3RepeatsARequestOfASilentlyLostConnection(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		storage, err := newS3Storage(nil, &Config{
			RemoteFolder: "folder", Secrets: []string{"key", "secret"},
			S3: &S3Config{Endpoint: "https://service.invalid", Bucket: "bucket", PathStyle: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		served := make(oneConnListener, 1)
		server := &http.Server{Protocols: new(http.Protocols), Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "data")
		})}
		server.Protocols.SetUnencryptedHTTP2(true)
		var background sync.WaitGroup
		background.Go(func() { _ = server.Serve(served) })

		transport := storage.client.Transport.(*serviceTransport)
		transport.stall = time.Hour // The PING must find the dead connection, not the request's own watchdog.
		dials := 0
		transport.secure.(*http.Transport).DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
			client, peer := net.Pipe()
			if dials++; dials == 1 {
				background.Go(func() { _, _ = io.Copy(io.Discard, peer) }) // It takes everything and never answers.
			} else {
				served <- peer
			}
			return h2Conn{client}, nil
		}

		start := time.Now()
		if data, err := storage.Get(t.Context(), "streams/s/c2s/000000000.seg"); err != nil || string(data) != "data" {
			t.Errorf("Get returned %q, %v", data, err)
		}
		if took, limit := time.Since(start), xnet.ChromeH2KeepAlivePeriod+15*time.Second+driveInitialBackoff; took > limit {
			t.Errorf("Get took %v, want at most %v", took, limit)
		}
		transport.CloseIdleConnections()
		_ = storage.Close()
		close(served)
		_ = server.Close()
		background.Wait()
	})
}
