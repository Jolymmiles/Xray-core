package multiplex

import (
	"context"
	"encoding/binary"
	"io"
	stdnet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
)

// Ported from the fork's common/mux pooled_reader_lifetime_test.go,
// mutex_writer_test.go, server_presence_test.go, server_test.go,
// response_sink_shutdown_test.go and max_reuse_test.go.

func noopDispatch(_ context.Context, _ net.Destination, link *buf.Link) error {
	go func() {
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if err != nil {
				return
			}
		}
	}()
	return nil
}

// When the end of the link ends the worker, a caller that waited on
// WaitClosed may release the reader it gave the worker: the worker is done
// with it, including the interrupt of its own shutdown. A worker that ends
// before its link can still be reading it (carrier.done).
func TestForkServerWorkerDoneMeansLinkIsFullyReleased(t *testing.T) {
	for i := 0; i < 1000; i++ {
		server, client := stdnet.Pipe()
		pooled := buf.NewPooledBufferedReader(buf.NewPooledReader(server), nil)
		worker := NewServerWorker(context.Background(), noopDispatch, &buf.Link{Reader: pooled, Writer: buf.Discard})
		_ = client.Close()
		_ = server.Close()
		<-worker.WaitClosed()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iteration %d: Release after WaitClosed panicked: %v", i, r)
				}
			}()
			pooled.Release()
		}()
	}
}

// interruptRecorder records the interrupt of a writer.
type interruptRecorder struct {
	buf.Writer
	interrupted atomic.Bool
}

func (w *interruptRecorder) Interrupt() { w.interrupted.Store(true) }

// A worker that ends must interrupt the writer it was given, or the peer
// reading it, such as an inbound copying the responses to its connection,
// waits for its own timeout.
func TestForkWorkerEndInterruptsItsWriter(t *testing.T) {
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	out := &interruptRecorder{Writer: buf.Discard}
	worker := NewServerWorker(context.Background(), noopDispatch, &buf.Link{Reader: reader, Writer: out})
	common.Must(writer.Close())
	select {
	case <-worker.WaitClosed():
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not end with its link")
	}
	for deadline := time.Now().Add(5 * time.Second); !out.interrupted.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the worker ended without interrupting its writer")
		}
	}
}

// A NEW frame for a session ID that is in use neither dispatches nor
// replaces the session that has it.
func TestForkServerDuplicateSessionDoesNotDispatchOrReplaceItsOwner(t *testing.T) {
	dispatched := make(chan net.Destination, 4)
	serverUplink, serverDownlink := forkLinkPair()
	worker := NewServerWorker(session.ContextWithInbound(context.Background(), &session.Inbound{User: vlessUser("alice", "55555555-5555-5555-5555-555555555555")}), func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		dispatched <- dest
		return noopDispatch(ctx, dest, link)
	}, serverUplink)
	t.Cleanup(func() { common.Close(serverDownlink.Writer); worker.Close() })
	destination := net.TCPDestination(net.DomainAddress("example.com"), 443)
	opening := func() buf.MultiBuffer {
		frame := buf.New()
		common.Must((FrameMetadata{SessionID: 7, SessionStatus: SessionStatusNew, Target: destination}).WriteTo(frame))
		return buf.MultiBuffer{frame}
	}
	common.Must(serverDownlink.Writer.WriteMultiBuffer(opening()))
	<-dispatched
	worker.RLock()
	owner := worker.sessions[7]
	worker.RUnlock()
	common.Must(serverDownlink.Writer.WriteMultiBuffer(opening()))
	select {
	case <-dispatched:
		t.Fatal("the duplicate session was dispatched")
	case <-time.After(200 * time.Millisecond):
	}
	worker.RLock()
	current := worker.sessions[7]
	worker.RUnlock()
	if current != owner || owner.phase != outputOpen {
		t.Fatal("the duplicate session replaced the session that had its ID")
	}
}

// A client takes a KeepAlive frame with padding as nothing: its sessions go
// on.
func TestForkClientSkipsKeepAlivePadding(t *testing.T) {
	pool, carriers := testPool(t, ClientStrategy{})
	a := pipeApp(t, pool)
	c := receiveCarrier(t, carriers)
	frames := serveFrames(c)
	id := frameUntil(t, frames, 1, SessionStatusNew, "the session").meta.SessionID
	keepAlive := buf.New()
	common.Must((FrameMetadata{SessionID: 0, SessionStatus: SessionStatusKeepAlive, Option: OptionData}).WriteTo(keepAlive))
	common.Must2(keepAlive.Write(binary.BigEndian.AppendUint16(nil, 300)))
	padding := buf.New()
	padding.Extend(300)
	common.Must(c.down.WriteMultiBuffer(buf.MultiBuffer{keepAlive, padding}))
	common.Must(c.down.WriteMultiBuffer(responseFrame(id, "after")))
	mb, err := a.output.ReadMultiBuffer()
	if err != nil || mb.String() != "after" {
		t.Fatalf("the session read %q (%v) after a padded KeepAlive, want after", mb.String(), err)
	}
	buf.ReleaseMulti(mb)
}

// stuckWriter is a VLESS writer whose client stopped reading: it holds its
// first write, ignoring interrupts, until release closes, and reports when
// that write returned. The carrier writes from one goroutine.
type stuckWriter struct {
	entered, release, returned chan struct{}
}

func newStuckWriter() stuckWriter {
	return stuckWriter{entered: make(chan struct{}), release: make(chan struct{}), returned: make(chan struct{})}
}

func (w stuckWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	select {
	case <-w.entered:
		return io.ErrClosedPipe
	default:
	}
	close(w.entered)
	<-w.release
	close(w.returned)
	return io.ErrClosedPipe
}

// Closing a worker must not wait for a response write stuck on its link: the
// connection closes only after the worker has finished.
func TestForkServerWorkerCloseDoesNotWaitForAStuckResponseWrite(t *testing.T) {
	serverReader, peerWriter := pipe.New(pipe.WithoutSizeLimit())
	out := newStuckWriter()
	t.Cleanup(func() {
		close(out.release)
		select {
		case <-out.returned:
		case <-time.After(5 * time.Second):
			t.Error("the stuck write did not return after its release")
		}
	})
	worker := NewServerWorker(context.Background(), func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		go func() { _ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("reply"))}) }()
		return noopDispatch(ctx, dest, link)
	}, &buf.Link{Reader: serverReader, Writer: out})
	frame := buf.New()
	common.Must((FrameMetadata{SessionID: 1, SessionStatus: SessionStatusNew, Target: net.TCPDestination(net.LocalHostIP, 80)}).WriteTo(frame))
	common.Must(peerWriter.WriteMultiBuffer(buf.MultiBuffer{frame}))
	select {
	case <-out.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the reply was not written")
	}
	closed := make(chan struct{})
	go func() { worker.Close(); <-worker.WaitClosed(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for a stuck response write")
	}
}

// echoPool returns a pool whose connections end at server workers that echo
// every session, and the number of connections it opened.
func echoPool(t *testing.T, strategy ClientStrategy) (*Pool, func() []*ClientWorker) {
	pool := NewPool(context.Background(), strategy, func(ctx context.Context) (context.Context, *buf.Link, error) {
		clientLink, serverLink := forkLinkPair()
		worker := NewServerWorker(context.Background(), func(ctx context.Context, dest net.Destination, link *buf.Link) error {
			go func() {
				_ = buf.Copy(link.Reader, link.Writer)
				common.Close(link.Writer)
			}()
			return nil
		}, serverLink)
		t.Cleanup(func() { worker.Close() })
		return ctx, clientLink, nil
	})
	return pool, func() []*ClientWorker {
		pool.access.Lock()
		defer pool.access.Unlock()
		return append([]*ClientWorker(nil), pool.workers...)
	}
}

func (a app) echo(t *testing.T, text string) {
	t.Helper()
	common.Must(a.input.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte(text))}))
	got := ""
	for len(got) < len(text) {
		mb, err := a.output.ReadMultiBuffer()
		got += mb.String()
		buf.ReleaseMulti(mb)
		if err != nil {
			t.Fatalf("echo of %q: read %q, %v", text, got, err)
		}
	}
	if got != text {
		t.Fatalf("echo of %q came back as %q", text, got)
	}
}

// Once a connection has admitted its lifetime budget of sessions, the next
// session opens a new one. The sessions on the exhausted connection keep
// flowing, and that connection closes once its last session ends.
func TestForkPoolReplacesAnExhaustedConnection(t *testing.T) {
	pool, workers := echoPool(t, ClientStrategy{MaxInnerConns: 8, MaxReuseTimes: 2})
	first := pipeApp(t, pool)
	second := pipeApp(t, pool)
	first.echo(t, "first")
	second.echo(t, "second")
	if n := len(workers()); n != 1 {
		t.Fatalf("%d connections within the budget, want 1", n)
	}
	exhausted := workers()[0]
	third := pipeApp(t, pool)
	third.echo(t, "third")
	if n := len(workers()); n != 2 {
		t.Fatalf("%d connections after the budget, want 2", n)
	}
	first.echo(t, "first, on the exhausted connection")
	common.Must(first.input.Close())
	common.Must(second.input.Close())
	first.waitDispatched(t, "the first session")
	second.waitDispatched(t, "the second session")
	select {
	case <-exhausted.WaitClosed():
	case <-time.After(5 * time.Second):
		t.Fatal("the exhausted connection stayed open 5s after its last session ended")
	}
	third.echo(t, "third, after the exhausted connection closed")
}

// The largest budget admits every session ID once, in order, and never
// wraps to an ID in use.
func TestForkClientWorkerLargestBudgetNeverWrapsIDs(t *testing.T) {
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	_ = writer
	sink, _ := pipe.New(pipe.WithoutSizeLimit())
	_ = sink
	_, upW := pipe.New(pipe.WithoutSizeLimit())
	worker := NewClientWorker(context.Background(), buf.Link{Reader: reader, Writer: upW}, ClientStrategy{})
	defer worker.Close()
	ctx := testOutboundContext()
	for want := 1; want <= 65535; want++ {
		s := NewSession(ctx, &buf.Link{Writer: buf.Discard})
		if !worker.TryAdmit(ctx, s) {
			t.Fatalf("session %d was refused", want)
		}
		if int(s.ID) != want {
			t.Fatalf("session %d got ID %d", want, s.ID)
		}
	}
	if worker.TryAdmit(ctx, NewSession(ctx, &buf.Link{Writer: buf.Discard})) {
		t.Fatal("a session past the ID space was admitted")
	}
	_ = session.ContextWithOutbounds
}
