package hysteria

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http/httpguts"
)

// namesRecorder keeps the headers of every answer.
type namesRecorder struct {
	header http.Header
	sent   map[int]http.Header
}

func (w *namesRecorder) Header() http.Header         { return w.header }
func (w *namesRecorder) Write(p []byte) (int, error) { return len(p), nil }
func (w *namesRecorder) WriteHeader(status int)      { w.sent[status] = w.header.Clone() }

// Over HTTP/3 one malformed name costs the visitor the whole answer, and Go's
// client accepts a space in the names that the site sends.
func TestMasqueradeProxyLeavesOutMalformedNames(t *testing.T) {
	site, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go func() {
		conn, err := site.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Read(make([]byte, 4096)); err != nil {
			t.Error(err)
		}
		_, err = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nBad Hint: a\r\nLink: </a>\r\n\r\n"+
			"HTTP/1.1 200 OK\r\nBad Name: a\r\nX-Kept: b\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\nBad Trailer: a\r\nX-Sum: 1\r\n\r\n")
		if err != nil {
			t.Error(err)
		}
	}()
	handler, err := NewMasquerade(context.Background(), &Config{MasqType: "proxy", MasqUrl: "http://" + site.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	w := &namesRecorder{header: make(http.Header), sent: make(map[int]http.Header)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	handler.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", "https://site.example/", nil))
	if w.sent[200].Get("X-Kept") == "" || w.header.Get(http.TrailerPrefix+"X-Sum") == "" {
		t.Errorf("good fields are missing: %v, then %v", w.sent, w.header)
	}
	if len(w.sent) != 1 {
		t.Errorf("the visitor gets the preliminary answer: %v", w.sent)
	}
	for _, header := range []http.Header{w.sent[200], w.header} {
		for name := range header {
			if !httpguts.ValidHeaderFieldName(name) && name[:min(8, len(name))] != http.TrailerPrefix {
				t.Errorf("the visitor gets %q", name)
			}
			if name == http.TrailerPrefix+"Bad Trailer" {
				t.Errorf("the visitor gets the trailer %q", name)
			}
		}
	}
}

// closableBody is not read after Close, as the body of an HTTP/3 request.
type closableBody struct {
	io.Reader
	closed bool
}

func (b *closableBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	return b.Reader.Read(p)
}

func (b *closableBody) Close() error {
	b.closed = true
	return nil
}

// Go's HTTP/2 client may give up on a connection before it reads the body. The
// request then goes out whole on another one.
func TestVisitorBodyIsSentAgainUnlessItWasRead(t *testing.T) {
	for _, content := range []string{"", "data"} {
		visitor := &closableBody{Reader: strings.NewReader(content)}
		body := &visitorBody{ReadCloser: visitor}
		if err := body.Close(); err != nil { // net/http does before it asks for the body again
			t.Fatal(err)
		}
		unread, err := body.again()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(unread); err != nil || string(got) != content {
			t.Errorf("the unread body gave %q and %v, want %q", got, err, content)
		}
		if err := body.Close(); err != nil || !visitor.closed {
			t.Errorf("the body %q stays open after it was read: %v", content, err)
		}
		read, err := body.again()
		if refused := err != nil; refused != (content != "") {
			t.Errorf("the body %q after it was read: %v, %v", content, read, err)
		}
		if err == nil {
			if got, err := io.ReadAll(read); err != nil || len(got) > 0 {
				t.Errorf("the empty body gives %q and %v the second time", got, err)
			}
		}
	}
}
