package splithttp

import (
	"bufio"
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
// it on any Put under -race, bypassing the response check entirely.
type singleUploadSocket struct{ socket any }

func (p *singleUploadSocket) Put(socket any) { p.socket = socket }
func (p *singleUploadSocket) Get() any {
	socket := p.socket
	p.socket = nil
	return socket
}

func TestHTTP11UploadRejectsPreviousRefusal(t *testing.T) {
	for _, mode := range []string{"explicit", "auto"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			written := make(chan struct{})
			refused := make(chan struct{}, 2)
			closed := make(chan struct{}, 2)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 1 || r.Method != http.MethodPost {
					t.Errorf("unexpected %s over %s", r.Method, r.Proto)
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
					return
				}
				select {
				case <-written: // The first post must return before its response.
				case <-ctx.Done():
					t.Error("first post waited for a response")
					return
				}
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(http.StatusForbidden)
				// The client may close the socket as soon as it reads the refusal.
				_ = http.NewResponseController(w).Flush()
				refused <- struct{}{}
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					closed <- struct{}{}
				}
			}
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
			dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port))
			client := createHTTPClient(ctx, dest, settings, nil).(*DefaultDialerClient)
			defer client.Close()
			client.uploadRawPool = new(singleUploadSocket)
			if (client.dialUploadConn == nil) != (mode == "auto") {
				t.Fatal("wrong upload path")
			}
			post := func(seq string) error {
				payload := buf.NewWithSize(32)
				if _, err := payload.Write([]byte("body")); err != nil {
					t.Fatal(err)
				}
				err := client.PostPacket(ctx, server.URL, "session", seq, buf.MultiBuffer{payload})
				if payload.Cap() != 0 {
					t.Error("upload retained its payload")
				}
				return err
			}
			if err := post("0"); err != nil {
				t.Fatal(err)
			}
			close(written)
			select {
			case <-refused:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			// The socket's reader takes the refusal and closes the socket.
			select {
			case <-closed:
			case <-ctx.Done():
				t.Fatal("refused socket stayed open")
			}
			if err := post("1"); err == nil || !strings.Contains(err.Error(), "403") {
				t.Fatalf("next upload returned %v after a 403", err)
			}
			if len(refused) != 0 {
				t.Fatal("sent another request after refusal")
			}
		})
	}
}

func TestHTTP11UploadDropsBrokenResponses(t *testing.T) {
	for name, response := range map[string]string{
		"malformed": "invalid\r\n",
		"truncated": "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			local, peer := net.Pipe()
			defer local.Close()
			defer peer.Close()
			if err := local.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			socket := &closeSignalingConn{Conn: local, closed: make(chan struct{})}
			client := &DefaultDialerClient{
				ctx: ctx, cancel: cancel, client: new(http.Client), transportConfig: &Config{},
				uploadRawPool:  new(singleUploadSocket),
				dialUploadConn: func(context.Context) (net.Conn, error) { return socket, nil },
			}
			defer client.Close()
			sent := make(chan error, 1)
			go func() {
				defer peer.Close()
				r, err := http.ReadRequest(bufio.NewReader(peer))
				if err == nil {
					err = r.Body.Close()
				}
				if err == nil {
					_, err = io.WriteString(peer, response)
				}
				sent <- err
			}()
			post := func() error {
				return client.PostPacket(ctx, "http://example.test/", "session", "1", buf.MultiBuffer{buf.FromBytes([]byte("x"))})
			}
			if err := post(); err != nil {
				t.Fatal(err)
			}
			if err := post(); err == nil || !strings.Contains(err.Error(), "response") {
				t.Fatalf("expected response error, got %v", err)
			}
			select {
			case err := <-sent:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			select {
			case <-socket.closed:
			case <-ctx.Done():
				t.Fatal("failed response retained its socket")
			}
		})
	}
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

// A server may close an upload socket after answering every request on it
// (Connection: close): the next post moves on to a new socket.
func TestHTTP11UploadMovesOnFromASocketTheServerClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	closed := make(chan struct{}, 2)
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return
		}
		requests.Add(1)
		w.Header().Set("Connection", "close")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.Start()
	defer server.Close()
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port))
	settings := &internet.MemoryStreamConfig{ProtocolSettings: &Config{Mode: "packet-up"}}
	client := createHTTPClient(ctx, dest, settings, nil).(*DefaultDialerClient)
	defer client.Close()
	client.uploadRawPool = new(singleUploadSocket)
	post := func(seq string) error {
		return client.PostPacket(ctx, server.URL, "session", seq, buf.MultiBuffer{buf.FromBytes([]byte("x"))})
	}
	if err := post("0"); err != nil {
		t.Fatal(err)
	}
	// Once the socket's reader has seen the close; a post written before
	// that is lost, and a later post on the socket reports it.
	socket := client.uploadRawPool.(*singleUploadSocket).socket.(*H1Conn)
	select {
	case <-socket.responses.done:
	case <-ctx.Done():
		t.Fatal("the server kept the socket")
	}
	if err := post("1"); err != nil {
		t.Fatalf("a post after the server closed an answered socket: %v", err)
	}
	for requests.Load() < 2 {
		select {
		case <-closed:
		case <-ctx.Done():
			t.Fatalf("the server got %d of 2 posts", requests.Load())
		}
	}
}
