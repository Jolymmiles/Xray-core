package inbound

import (
	"context"
	"errors"
	"io"
	stdnet "net"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

const (
	testIdle       = time.Minute
	testUplinkOnly = 10 * time.Second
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

// testResponse is a responseWriter over a pipe, which holds each write until
// the client reads it.
type testResponse struct {
	*responseWriter
	ctx    context.Context
	client stdnet.Conn
}

func newTestResponse(t *testing.T) testResponse {
	t.Helper()
	server, client := stdnet.Pipe()
	header := buf.NewBufferedWriter(buf.NewWriter(server))
	if _, err := header.Write([]byte("header ")); err != nil {
		t.Fatal(err)
	}
	header.SetFlushNext()
	ctx, cancel := context.WithCancel(t.Context())
	w := &responseWriter{
		conn: server, header: header, body: markedBody{header}, signal: true,
		uplinkOnly: testUplinkOnly, endRequest: cancel, over: make(chan struct{}),
	}
	w.idle = newIdleTimer(testIdle, w.cut)
	t.Cleanup(func() {
		w.idle.stop()
		cancel()
		_, _ = server.Close(), client.Close()
	})
	return testResponse{w, ctx, client}
}

// serve returns as Process does: it waits for the response and gives the
// connection back to the worker, which closes it.
func (r testResponse) serve() {
	r.wait(r.ctx)
	_ = r.conn.Close()
}

func (r testResponse) write(payload string) <-chan error {
	written := make(chan error, 1)
	go func() { written <- r.WriteMultiBuffer(buf.MergeBytes(nil, []byte(payload))) }()
	return written
}

// An outbound may end the response while a write waits for a client that does
// not read, and may return: ending it does not wait, but the connection stays
// until that write is through and the response has the end the outbound gave
// it.
func TestResponseWaitsForTheWriteUnderWay(t *testing.T) {
	for _, test := range []struct {
		name string
		end  func(*responseWriter)
		want string
	}{
		{"finished", func(w *responseWriter) { _ = w.Close() }, "header hello."},
		{"broken", (*responseWriter).Interrupt, "header hello"},
		{"finished first", func(w *responseWriter) { _ = w.Close(); w.Interrupt() }, "header hello."},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				response := newTestResponse(t)
				written := response.write("hello")
				synctest.Wait() // the write waits for a reader
				served := make(chan struct{})
				go func() { // the outbound returns before the end is known
					response.serve()
					close(served)
				}()
				synctest.Wait()

				start := time.Now()
				test.end(response.responseWriter)
				if waited := time.Since(start); waited != 0 {
					t.Fatalf("ending the response took %v", waited)
				}
				time.Sleep(testIdle / 2)
				got, err := io.ReadAll(response.client)
				if err != nil || string(got) != test.want {
					t.Fatalf("the client read %q, %v, want %q", got, err, test.want)
				}
				if err := <-written; err != nil {
					t.Fatal(err)
				}
				<-served
			})
		})
	}
}

// A client that does not read keeps the connection no longer than the idle
// timeout, whether data or the end of the response waits for it. The first
// write does not count as traffic, as before the sync, whose inbound wrote it
// outside its timer.
func TestResponseGivesUpAtTheIdleTimeout(t *testing.T) {
	for _, data := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			response := newTestResponse(t)
			start := time.Now()
			if data {
				written := response.write("hello")
				defer func() {
					if err := <-written; err == nil {
						t.Error("the write that nobody read succeeded")
					}
				}()
				synctest.Wait()
			}
			_ = response.Close()
			response.serve()
			if waited := time.Since(start); waited != testIdle {
				t.Fatalf("with data %v: the request ended after %v, want %v", data, waited, testIdle)
			}
		})
	}
}

// Once the upload has ended, a response whose one reply is its last traffic
// ends downlinkOnly after the upload, as a DNS query over UDP does, and as it
// did before the sync.
func TestResponseFirstReplyDoesNotExtendTheIdleTimeout(t *testing.T) {
	const downlinkOnly = time.Second
	synctest.Test(t, func(t *testing.T) {
		response := newTestResponse(t)
		go func() { _, _ = io.Copy(io.Discard, response.client) }()
		start := time.Now()
		response.idle.reset(downlinkOnly) // as the request reader at the end of the upload
		if err := <-response.write("reply"); err != nil {
			t.Fatal(err)
		}
		<-response.ctx.Done()
		if waited := time.Since(start); waited != downlinkOnly {
			t.Fatalf("the request ended after %v, want %v", waited, downlinkOnly)
		}
	})
}

// The idle timeout may come right after the response has finished, before the
// goroutine that ends it runs. It closes the connection all the same and
// leaves that goroutine to write to a client that does not read.
func TestResponseCutDoesNotWaitForTheClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		response := newTestResponse(t)
		time.Sleep(testIdle - time.Nanosecond)
		response.state.Store(responseFinished) // the goroutine is late
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if response.ctx.Err() == nil {
			t.Fatal("the request goes on")
		}
		if _, err := response.client.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("the client read %v, want the end of the connection", err)
		}
	})
}

// The outbound's timer runs out with the inbound's, and either may be run
// first: what the outbound then does to the writer is not the end of the
// response.
func TestResponseIsCutWhenTheOutboundGivesUpToo(t *testing.T) {
	for _, data := range []string{"", "hello"} {
		synctest.Test(t, func(t *testing.T) {
			response := newTestResponse(t)
			read := make(chan string, 1)
			go func() {
				all, _ := io.ReadAll(response.client)
				read <- string(all)
			}()
			want := ""
			if data != "" {
				if err := <-response.write(data); err != nil {
					t.Fatal(err)
				}
				want = "header " + data
			}
			response.idle.reset(testIdle)
			response.idle.timer.Stop() // its goroutine is late
			time.Sleep(testIdle)
			_ = response.Close()
			response.serve()
			if got := <-read; got != want {
				t.Fatalf("the client read %q, want %q", got, want)
			}
		})
	}
}

// A finished response with data leaves the request to the client's upload for
// uplinkOnly after its last batch; any other end is the end of the request.
func TestResponseEndsTheRequest(t *testing.T) {
	for _, test := range []struct {
		name string
		data bool
		end  func(*responseWriter)
		want time.Duration
	}{
		{"finished", true, func(w *responseWriter) { _ = w.Close() }, testUplinkOnly},
		{"finished empty", false, func(w *responseWriter) { _ = w.Close() }, 0},
		{"broken", true, (*responseWriter).Interrupt, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				response := newTestResponse(t)
				go func() { _, _ = io.Copy(io.Discard, response.client) }()
				if test.data {
					if err := <-response.write("hello"); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				test.end(response.responseWriter)
				<-response.ctx.Done()
				if waited := time.Since(start); waited != test.want {
					t.Fatalf("the request ended after %v, want %v", waited, test.want)
				}
			})
		})
	}
}

// An outbound that writes an empty batch does not end the response with it,
// and nothing follows the end.
func TestResponseWriterTakesOnlyData(t *testing.T) {
	response := newTestResponse(t)
	read := make(chan string, 1)
	go func() {
		all, _ := io.ReadAll(response.client)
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
	response.serve()
	if empty.Cap() != 0 || late.Cap() != 0 {
		t.Fatal("a batch that was not written stayed out of the pool")
	}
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
	response := newTestResponse(t)
	response.body = droppingBody{}
	if err := response.WriteMultiBuffer(buf.MergeBytes(nil, []byte("too large"))); err != nil {
		t.Fatal(err)
	}
	read := make(chan string, 1)
	go func() {
		all, _ := io.ReadAll(response.client)
		read <- string(all)
	}()
	response.Interrupt()
	response.serve()
	if got := <-read; got != "header " {
		t.Fatalf("the client read %q, want the header", got)
	}
}

// The end of the outbound can come while the idle timer is expiring. It must
// not pass for the end of the response then either.
func TestResponseEndDuringIdleExpiryWritesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTestResponse(t)
		read := make(chan string, 1)
		go func() {
			all, _ := io.ReadAll(r.client)
			read <- string(all)
		}()
		if err := <-r.write("hello"); err != nil {
			t.Fatal(err)
		}
		expiring := make(chan struct{})
		r.idle.access.Lock()
		r.idle.expire = func() {
			close(expiring)
			// Let the other side run. It may wait for a lock, so no sleep:
			// the time of the bubble would stand still.
			for i := 0; i < 1000 && r.state.Load() == responseOpen; i++ {
				runtime.Gosched()
			}
			r.cut()
		}
		r.idle.access.Unlock()
		go func() {
			<-expiring
			_ = r.Close()
		}()
		r.serve()
		if got := <-read; got != "header hello" {
			t.Fatalf("idle-cut response sent %q", got)
		}
	})
}
