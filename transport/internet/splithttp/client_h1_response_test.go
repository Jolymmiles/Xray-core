package splithttp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// Keep one socket across sequential posts. A real sync.Pool may discard
// it on any Put, so posts would spread over sockets.
type singleUploadSocket struct{ socket any }

func (p *singleUploadSocket) Put(socket any) { p.socket = socket }
func (p *singleUploadSocket) Get() any {
	socket := p.socket
	p.socket = nil
	return socket
}

// newH1UploadTestClient returns a packet-up client of server whose posts
// share one socket. In "auto" mode the TLS server's ALPN picks HTTP/1.1.
func newH1UploadTestClient(t *testing.T, ctx context.Context, server *httptest.Server, mode string, config *Config) *DefaultDialerClient {
	t.Helper()
	settings := &internet.MemoryStreamConfig{ProtocolSettings: config}
	if mode == "auto" {
		server.StartTLS()
		pin := sha256.Sum256(server.Certificate().Raw)
		settings.SecuritySettings = &xtls.Config{Fingerprint: "chrome", PinnedPeerCertSha256: [][]byte{pin[:]}}
	} else {
		server.Start()
	}
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port))
	client := createHTTPClient(ctx, dest, settings, nil).(*DefaultDialerClient)
	if (client.dialUploadConn == nil) != (mode == "auto") {
		t.Fatal("wrong upload path")
	}
	client.uploadRawPool = new(singleUploadSocket)
	return client
}

// HTTP/1.1 posts are pipelined, as upstream's: a post returns once its
// request is written and never waits for an earlier post's response, so
// packet-up pacing does not fall to one post per round trip.
func TestHTTP11UploadsDoNotWaitForResponses(t *testing.T) {
	for _, mode := range []string{"explicit", "auto"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			release := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					return
				}
				select {
				case <-release:
				case <-ctx.Done():
					return
				}
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(http.StatusOK)
			}))
			settings := &internet.MemoryStreamConfig{ProtocolSettings: &Config{Mode: "packet-up"}}
			if mode == "auto" {
				server.StartTLS()
				pin := sha256.Sum256(server.Certificate().Raw)
				settings.SecuritySettings = &xtls.Config{Fingerprint: "chrome", PinnedPeerCertSha256: [][]byte{pin[:]}}
			} else {
				server.Start()
			}
			defer server.Close()
			defer server.CloseClientConnections()
			defer close(release)
			dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port))
			client := createHTTPClient(ctx, dest, settings, nil).(*DefaultDialerClient)
			defer client.Close()
			client.uploadRawPool = new(singleUploadSocket)
			posted := make(chan error, 1)
			go func() {
				for seq := range 3 {
					payload := buf.New()
					if _, err := payload.Write([]byte("body")); err != nil {
						posted <- err
						return
					}
					if err := client.PostPacket(ctx, server.URL, "session", strconv.Itoa(seq), buf.MultiBuffer{payload}); err != nil {
						posted <- err
						return
					}
				}
				posted <- nil
			}()
			select {
			case err := <-posted:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("a post waited for the response to an earlier one")
			}
		})
	}
}

// The client reads and discards its upload responses. A server writes each
// answer before it reads the next post on the socket, so responses the
// client leaves unread fill its receive window and the server's send buffer,
// the server blocks writing one, and every later post on the socket stalls.
func TestHTTP11UploadDrainsResponses(t *testing.T) {
	const posts = 32
	// 32 MiB of answers, several times what the two socket buffers hold.
	answer := bytes.Repeat([]byte("x"), 1<<20)
	for _, mode := range []string{"explicit", "auto"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var handled atomic.Int32
			all := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					return
				}
				if handled.Add(1) == posts {
					close(all)
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(answer)))
				_, _ = w.Write(answer)
			}))
			defer server.Close()
			defer server.CloseClientConnections()
			client := newH1UploadTestClient(t, ctx, server, mode, &Config{Mode: "packet-up"})
			defer client.Close()
			for seq := range posts {
				if err := client.PostPacket(ctx, server.URL, "session", strconv.Itoa(seq), buf.MultiBuffer{buf.FromBytes([]byte("x"))}); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-all:
			case <-ctx.Done():
				t.Fatalf("the server stopped reading posts after %d of %d: the client left its responses unread", handled.Load(), posts)
			}
		})
	}
}

// The client parses no upload response, so a refusal of one session's post
// cannot fail a post of another session that shares the socket, as XMUX
// sessions of one client do. A refused post goes unnoticed, as upstream's.
func TestHTTP11UploadRefusalDoesNotFailAnotherSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	refused := make(chan struct{}, 1)
	accepted := make(chan string, 4)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Length", "0")
		if strings.Contains(r.URL.Path, "sessionA") {
			// As hub.go answers a post that races the end of its session.
			w.WriteHeader(http.StatusInternalServerError)
			_ = http.NewResponseController(w).Flush()
			refused <- struct{}{}
			return
		}
		w.WriteHeader(http.StatusOK)
		accepted <- r.URL.Path
	}))
	defer server.Close()
	client := newH1UploadTestClient(t, ctx, server, "explicit", &Config{Mode: "packet-up"})
	defer client.Close()
	post := func(session, seq string) error {
		return client.PostPacket(ctx, server.URL+"/", session, seq, buf.MultiBuffer{buf.FromBytes([]byte("x"))})
	}
	wait := func(c <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-c:
		case <-ctx.Done():
			t.Fatal(what)
		}
	}
	if err := post("sessionB", "0"); err != nil {
		t.Fatal(err)
	}
	if err := post("sessionA", "5"); err != nil {
		t.Fatal(err)
	}
	wait(refused, "the server did not get session A's post")
	if err := post("sessionB", "1"); err != nil {
		t.Fatalf("session B failed after session A's refusal: %v", err)
	}
	for _, want := range []string{"/sessionB/0", "/sessionB/1"} {
		select {
		case got := <-accepted:
			if got != want {
				t.Fatalf("server accepted %s, want %s", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("the server did not get %s", want)
		}
	}
	if client.IsClosed() {
		t.Fatal("a refusal retired the client")
	}
}

// A server may close an upload socket after answering every request on it
// (an idle timeout, Connection: close). The client closes the socket when
// its drain sees the end, and the next post moves on to a new socket. With
// uplinkHTTPMethod HEAD the answers carry no body; nothing parses them.
func TestHTTP11UploadMovesOnFromASocketTheServerClosed(t *testing.T) {
	for _, method := range []string{"POST", "HEAD"} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var answered atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != method {
					t.Errorf("got %s, want %s", r.Method, method)
				}
				_, _ = io.Copy(io.Discard, r.Body)
				answered.Add(1)
				w.WriteHeader(http.StatusOK) // as hub.go: no body, no explicit length
			}))
			defer server.Close()
			config := &Config{Mode: "packet-up", UplinkHTTPMethod: method}
			if method == "HEAD" {
				config.UplinkDataPlacement = PlacementHeader
			}
			client := newH1UploadTestClient(t, ctx, server, "explicit", config)
			defer client.Close()
			sockets := make(chan *closeSignalingConn, 4)
			dial := client.dialUploadConn
			client.dialUploadConn = func(ctx context.Context) (net.Conn, error) {
				conn, err := dial(ctx)
				if err != nil {
					return nil, err
				}
				socket := &closeSignalingConn{Conn: conn, closed: make(chan struct{})}
				sockets <- socket
				return socket, nil
			}
			post := func(seq int) error {
				return client.PostPacket(ctx, server.URL+"/", "session", strconv.Itoa(seq), buf.MultiBuffer{buf.FromBytes([]byte("x"))})
			}
			for seq := range 3 {
				if err := post(seq); err != nil {
					t.Fatal(err)
				}
			}
			for answered.Load() < 3 {
				select {
				case <-ctx.Done():
					t.Fatalf("the server answered %d of 3 posts", answered.Load())
				case <-time.After(time.Millisecond):
				}
			}
			first := <-sockets
			server.CloseClientConnections()
			select {
			case <-first.closed:
			case <-ctx.Done():
				t.Fatal("the client kept a socket the server closed")
			}
			if err := post(3); err != nil {
				t.Fatalf("a post after the server closed an answered socket: %v", err)
			}
			for answered.Load() < 4 {
				select {
				case <-ctx.Done():
					t.Fatal("the post after the close did not reach the server")
				case <-time.After(time.Millisecond):
				}
			}
			if len(sockets) != 1 {
				t.Fatalf("%d sockets dialed after the close, want 1", len(sockets))
			}
			if client.IsClosed() {
				t.Fatal("a clean close retired the client")
			}
		})
	}
}
