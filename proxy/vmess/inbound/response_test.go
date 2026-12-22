package inbound

import (
	"errors"
	"io"
	stdnet "net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// markedBody writes a batch as it is and an empty one, the termination chunk,
// as a full stop.
type markedBody struct{ buf.Writer }

func (w markedBody) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if mb.IsEmpty() {
		mb = buf.MergeBytes(nil, []byte("."))
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func newTestResponse(t *testing.T) (*responseWriter, stdnet.Conn) {
	t.Helper()
	server, client := stdnet.Pipe()
	t.Cleanup(func() { _, _ = server.Close(), client.Close() })
	header := buf.NewBufferedWriter(buf.NewWriter(server))
	if _, err := header.Write([]byte("header ")); err != nil {
		t.Fatal(err)
	}
	header.SetFlushNext()
	return &responseWriter{conn: server, header: header, body: markedBody{header}, signal: true, endRequest: func() {}}, client
}

// Closing the writer does not wait for a write that is stuck on a client that
// does not read. That write ends the response when it gets through.
func TestResponseWriterClosesPastAWriteInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		response, client := newTestResponse(t)
		written := make(chan error, 1)
		go func() { written <- response.WriteMultiBuffer(buf.MergeBytes(nil, []byte("hello"))) }()
		synctest.Wait() // the write waits for a reader

		start := time.Now()
		if err := response.Close(); err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("Close waited %v for the write in flight", waited)
		}
		got := make([]byte, len("header hello."))
		if _, err := io.ReadFull(client, got); err != nil || string(got) != "header hello." {
			t.Fatalf("the client read %q, %v, want the whole response and its end", got, err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	})
}

// The write that ends a response gives a client that does not read a few
// seconds and then closes the connection.
func TestResponseWriterGivesUpOnAClientThatDoesNotRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		response, client := newTestResponse(t)
		start := time.Now()
		if err := response.Close(); err == nil {
			t.Fatal("Close reported a header that nobody read as sent")
		}
		if waited := time.Since(start); waited != responseEndTimeout {
			t.Fatalf("Close waited %v, want %v", waited, responseEndTimeout)
		}
		if _, err := client.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("the connection is still open: %v", err)
		}
	})
}

// An outbound that writes an empty batch does not end the response with it,
// and nothing follows the end.
func TestResponseWriterTakesOnlyData(t *testing.T) {
	response, client := newTestResponse(t)
	read := make(chan string, 1)
	go func() {
		all, _ := io.ReadAll(client)
		read <- string(all)
	}()
	empty, late := buf.New(), buf.New()
	defer empty.Release()
	defer late.Release()
	_, _ = late.WriteString("late")

	for _, mb := range []buf.MultiBuffer{{empty}, buf.MergeBytes(nil, []byte("hello"))} {
		if err := response.WriteMultiBuffer(mb); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := response.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := response.WriteMultiBuffer(buf.MultiBuffer{late}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("a write after the end returned %v, want %v", err, io.ErrClosedPipe)
	}
	response.release()
	if empty.Cap() != 0 || late.Cap() != 0 {
		t.Fatal("a batch that was not written stayed out of the pool")
	}
	_ = response.conn.Close()
	if got := <-read; got != "header hello." {
		t.Fatalf("the client read %q, want %q", got, "header hello.")
	}
}

// droppingBody drops every batch without an error, as the chunk writer does
// with a datagram that fits no chunk.
type droppingBody struct{}

func (droppingBody) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

// A response whose data the chunk writer dropped still has its header to
// send when it breaks off.
func TestResponseWriterSendsTheHeaderAfterDroppedData(t *testing.T) {
	response, client := newTestResponse(t)
	response.body = droppingBody{}
	if err := response.WriteMultiBuffer(buf.MergeBytes(nil, []byte("too large"))); err != nil {
		t.Fatal(err)
	}
	read := make(chan string, 1)
	go func() {
		all, _ := io.ReadAll(client)
		read <- string(all)
	}()
	response.Interrupt()
	response.release()
	_ = response.conn.Close()
	if got := <-read; got != "header " {
		t.Fatalf("the client read %q, want the header", got)
	}
}
