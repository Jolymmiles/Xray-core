package singmux

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// silentConnectStream opens a client stream whose CONNECT the server receives
// and never answers, over real HTTP/2.
func silentConnectStream(t *testing.T) *h2ClientStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	clientConn, serverConn := net.Pipe()
	entered := make(chan struct{})
	served := make(chan struct{})
	go func() {
		defer close(served)
		(&http2.Server{}).ServeConn(serverConn, &http2.ServeConnOpts{
			Handler: http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
				close(entered)
				select {
				case <-request.Context().Done():
				case <-ctx.Done():
				}
			}),
		})
	}()
	t.Cleanup(func() {
		cancel()
		_ = clientConn.Close()
		_ = serverConn.Close()
		select {
		case <-served:
		case <-time.After(2 * time.Second):
			t.Error("the HTTP/2 server did not stop")
		}
	})
	session, err := newH2ClientSession(clientConn)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := session.OpenStream(ctx, func() {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the CONNECT did not reach the server")
	}
	return stream.(*h2ClientStream)
}

func writeResult(t *testing.T, stream net.Conn, payload []byte) error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		_, err := stream.Write(payload)
		result <- err
	}()
	select {
	case err := <-result:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("the write waited for the response to the CONNECT")
		return nil
	}
}

// A write past its deadline ends while the CONNECT is unanswered. The stream
// used to wait for the response, to tell a refused stream from a broken one,
// also when its own deadline had ended the write.
func TestH2ClientStreamWriteDeadlineWhileTheConnectWaits(t *testing.T) {
	stream := silentConnectStream(t)
	if err := stream.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	// More than the initial HTTP/2 send window, so that the write blocks.
	if err := writeResult(t, stream, make([]byte, 4<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write past the deadline = %v, want os.ErrDeadlineExceeded", err)
	}
}

// A write after CloseWrite fails at once while the CONNECT is unanswered: the
// client ended the upload itself, so there is no refusal to wait for.
func TestH2ClientStreamWriteAfterCloseWriteWhileTheConnectWaits(t *testing.T) {
	stream := silentConnectStream(t)
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := writeResult(t, stream, []byte("late")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after CloseWrite = %v, want io.ErrClosedPipe", err)
	}
}

// The transport closes the request body of a stream that ends before its
// response, and with a stuck carrier the response can follow much later. The
// write deadline bounds the wait for it.
func TestH2ClientStreamWriteDeadlineBoundsTheWaitForARefusal(t *testing.T) {
	requestReader, requestWriter := io.Pipe()
	body := &h2RequestBody{reader: requestReader, started: make(chan struct{})}
	stream := &h2ClientStream{
		reader: &h2Response{done: make(chan struct{})},
		writer: requestWriter,
		cancel: func() {},

		uploadEnded: make(chan struct{}),
	}
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stream.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := writeResult(t, stream, []byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write past the deadline = %v, want os.ErrDeadlineExceeded", err)
	}
}
