package multiplex

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/pipe"
)

// Ported from the fork's common/mux client_carrier_*_test.go and
// client_downlink_test.go. The old engine read its carrier through a pipe
// that an outbound filled, and its tests covered taking that pipe over when
// the outbound returned. The upstream engine reads the connection itself, so
// only the properties that do not depend on that pipe are ported here; the
// rest are listed in docs/FORK.md with the reason.

// serverFrame is a frame the client sent, as the server reads it.
type serverFrame struct {
	meta FrameMetadata
	data string
}

// serveFrames reads the client's frames from c and sends them on frames.
func serveFrames(c *testCarrier) chan serverFrame {
	frames := make(chan serverFrame, 64)
	go func() {
		defer close(frames)
		reader := &buf.BufferedReader{Reader: c.up}
		defer func() { buf.ReleaseMulti(reader.Buffer) }()
		for {
			var meta FrameMetadata
			if err := meta.Unmarshal(reader, false); err != nil {
				return
			}
			var data []byte
			if meta.Option.Has(OptionData) {
				var size [2]byte
				if _, err := io.ReadFull(reader, size[:]); err != nil {
					return
				}
				data = make([]byte, int(size[0])<<8|int(size[1]))
				if _, err := io.ReadFull(reader, data); err != nil {
					return
				}
			}
			frames <- serverFrame{meta, string(data)}
		}
	}()
	return frames
}

func nextFrame(t *testing.T, frames chan serverFrame, what string) serverFrame {
	t.Helper()
	select {
	case f, ok := <-frames:
		if !ok {
			t.Fatalf("the connection ended before %s", what)
		}
		return f
	case <-time.After(5 * time.Second):
		t.Fatalf("no frame for %s", what)
	}
	return serverFrame{}
}

// frameUntil returns the first frame of session id with the given status.
func frameUntil(t *testing.T, frames chan serverFrame, id uint16, status SessionStatus, what string) serverFrame {
	t.Helper()
	for {
		f := nextFrame(t, frames, what)
		if f.meta.SessionID == id && f.meta.SessionStatus == status {
			return f
		}
	}
}

// app is an application session on a pool: the test writes its upload into
// input and reads its reply from output.
type app struct {
	input      *pipe.Writer
	output     *pipe.Reader
	reader     buf.Reader // the reply, if output is nil
	dispatched chan error
}

func startApp(t *testing.T, pool *Pool, output buf.Writer, outputReader *pipe.Reader) app {
	t.Helper()
	inputReader, input := pipe.New(pipe.WithoutSizeLimit())
	t.Cleanup(func() { common.Interrupt(input) })
	return app{input: input, output: outputReader, dispatched: dispatchSession(t, pool, &buf.Link{Reader: inputReader, Writer: output})}
}

func pipeApp(t *testing.T, pool *Pool) app {
	t.Helper()
	outputReader, output := pipe.New(pipe.WithoutSizeLimit())
	return startApp(t, pool, output, outputReader)
}

func (a app) waitDispatched(t *testing.T, what string) error {
	t.Helper()
	select {
	case err := <-a.dispatched:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("Dispatch did not return: %s", what)
		return nil
	}
}

// readAll reads the application's reply to its end, or fails after 5s.
func (a app) readAll(t *testing.T, what string) string {
	t.Helper()
	reply := a.reader
	if a.output != nil {
		reply = a.output
	}
	done := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(&buf.BufferedReader{Reader: reply})
		done <- data
	}()
	select {
	case data := <-done:
		return string(data)
	case <-time.After(5 * time.Second):
		t.Fatalf("the reply did not end: %s", what)
		return ""
	}
}

// With a live connection the order of the downlink stands: Mux.Cool has no
// flow control of its own, and a session whose application does not read
// holds what follows it.
func TestForkClientKeepsTheDownlinkInOrderWhileItsCarrierLives(t *testing.T) {
	pool, carriers := testPool(t, ClientStrategy{})
	slowReader, slowOutput := pipe.New()
	sink := &heldWriter{Writer: slowOutput, writing: make(chan struct{}), resume: make(chan struct{})}
	resume := sync.OnceFunc(func() { close(sink.resume) })
	defer resume()
	slow := startApp(t, pool, sink, slowReader)
	c := receiveCarrier(t, carriers)
	frames := serveFrames(c)
	slowID := frameUntil(t, frames, 1, SessionStatusNew, "the slow session").meta.SessionID
	fast := pipeApp(t, pool)
	fastID := frameUntil(t, frames, 2, SessionStatusNew, "the fast session").meta.SessionID

	common.Must(c.down.WriteMultiBuffer(responseFrame(slowID, "s1")))
	<-sink.writing
	common.Must(c.down.WriteMultiBuffer(responseFrame(fastID, "f1")))
	got := make(chan buf.MultiBuffer, 1)
	go func() {
		mb, _ := fast.output.ReadMultiBuffer()
		got <- mb
	}()
	select {
	case mb := <-got:
		t.Fatalf("the sibling read %q past a session that does not read, under a live connection", mb.String())
	case <-time.After(200 * time.Millisecond):
	}
	resume()
	if mb := <-got; mb.String() != "f1" {
		t.Fatalf("the sibling read %q after the slow session was served, want f1", mb.String())
	}
	_ = slow
}

// A session whose application does not read must not hold the end of its
// siblings when the outbound gives its connection up, as the old engine's
// carrier returned. The reader held on that session's write reads nothing,
// so a connection that dies under it is noticed only by a write or by the
// outbound's idle timeout (docs/FORK.md).
func TestForkClientEndsSiblingsOfASessionThatDoesNotRead(t *testing.T) {
	pool, carriers := testPool(t, ClientStrategy{})
	slowReader, slowOutput := pipe.New()
	sink := &heldWriter{Writer: slowOutput, writing: make(chan struct{}), resume: make(chan struct{})}
	resume := sync.OnceFunc(func() { close(sink.resume) })
	defer resume()
	startApp(t, pool, sink, slowReader)
	c := receiveCarrier(t, carriers)
	frames := serveFrames(c)
	slowID := frameUntil(t, frames, 1, SessionStatusNew, "the slow session").meta.SessionID
	sibling := pipeApp(t, pool)
	frameUntil(t, frames, 2, SessionStatusNew, "the sibling")

	common.Must(c.down.WriteMultiBuffer(responseFrame(slowID, "s1")))
	<-sink.writing
	c.cancel() // the outbound gives the connection up
	sibling.waitDispatched(t, "the sibling of a session that does not read, after the connection ended")
	if reply := sibling.readAll(t, "the sibling"); reply != "" {
		t.Fatalf("the sibling read %q, want nothing", reply)
	}
}

// failingWriter fails every write: an application whose output is gone.
type failingWriter struct{}

func (failingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return errors.New("broken output")
}

// With a live connection, a session whose output fails a write is closed,
// the rest of that frame is skipped, and the downlink goes on to the others.
func TestForkClientClosesASessionWhoseOutputFailsAndGoesOn(t *testing.T) {
	pool, carriers := testPool(t, ClientStrategy{})
	broken := startApp(t, pool, failingWriter{}, nil)
	c := receiveCarrier(t, carriers)
	frames := serveFrames(c)
	brokenID := frameUntil(t, frames, 1, SessionStatusNew, "the broken session").meta.SessionID
	other := pipeApp(t, pool)
	otherID := frameUntil(t, frames, 2, SessionStatusNew, "the other session").meta.SessionID

	common.Must(c.down.WriteMultiBuffer(responseFrame(brokenID, "lost")))
	common.Must(c.down.WriteMultiBuffer(responseFrame(otherID, "kept")))
	frameUntil(t, frames, brokenID, SessionStatusEnd, "the END of the broken session")
	broken.waitDispatched(t, "the broken session")
	mb, err := other.output.ReadMultiBuffer()
	if err != nil || mb.String() != "kept" {
		t.Fatalf("the other session read %q (%v), want kept", mb.String(), err)
	}
	buf.ReleaseMulti(mb)
}

// A session ends when its application goes away or ends its upload: Mux.Cool
// has no half-close. A failed upload marks the END with the error option.
func TestForkClientEndsASessionWithItsUpload(t *testing.T) {
	for name, failed := range map[string]bool{"end of upload": false, "application gone": true} {
		t.Run(name, func(t *testing.T) {
			pool, carriers := testPool(t, ClientStrategy{})
			a := pipeApp(t, pool)
			c := receiveCarrier(t, carriers)
			frames := serveFrames(c)
			id := frameUntil(t, frames, 1, SessionStatusNew, "the session").meta.SessionID
			if failed {
				a.input.Interrupt()
			} else {
				common.Must(a.input.Close())
			}
			end := frameUntil(t, frames, id, SessionStatusEnd, "the END")
			if end.meta.Option.Has(OptionError) != failed {
				t.Fatalf("the END has option %d, want the error option %t", end.meta.Option, failed)
			}
			a.waitDispatched(t, "after the upload ended")
		})
	}
}

// onceFailingReader returns its batches with err on the first read and
// reports every later read, which a reader that is not a pipe may hold.
type onceFailingReader struct {
	batch    string
	err      error
	reads    int
	readMore chan struct{}
}

func (r *onceFailingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.reads++
	if r.reads > 1 {
		close(r.readMore)
		select {}
	}
	if r.batch == "" {
		return nil, r.err
	}
	return buf.MultiBuffer{buf.FromBytes([]byte(r.batch))}, r.err
}

// The last batch of an upload reaches the peer when its read also brings the
// result that ends the upload, the END says whether the upload ended or
// failed, and the input is not read again. That holds for the first read too.
func TestForkClientSendsTheLastBatchAndMarksAFailedUpload(t *testing.T) {
	for name, input := range map[string]*onceFailingReader{
		"last batch with EOF":          {batch: "last", err: io.EOF},
		"last batch with a failure":    {batch: "last", err: errors.New("reset")},
		"first read fails":             {err: errors.New("reset")},
		"first read ends with no data": {err: io.EOF},
	} {
		t.Run(name, func(t *testing.T) {
			input.readMore = make(chan struct{})
			pool, carriers := testPool(t, ClientStrategy{})
			outputReader, output := pipe.New(pipe.WithoutSizeLimit())
			_ = outputReader
			dispatched := dispatchSession(t, pool, &buf.Link{Reader: input, Writer: output})
			c := receiveCarrier(t, carriers)
			frames := serveFrames(c)
			var data string
			var end serverFrame
			for {
				f := nextFrame(t, frames, "the session's frames")
				data += f.data
				if f.meta.SessionStatus == SessionStatusEnd {
					end = f
					break
				}
			}
			if data != input.batch {
				t.Fatalf("the peer got %q, want %q", data, input.batch)
			}
			failed := input.err != io.EOF
			if end.meta.Option.Has(OptionError) != failed {
				t.Fatalf("the END has option %d, want the error option %t", end.meta.Option, failed)
			}
			select {
			case <-dispatched:
			case <-time.After(5 * time.Second):
				t.Fatal("Dispatch did not return")
			}
			select {
			case <-input.readMore:
				t.Fatal("the input was read again after it failed")
			default:
			}
		})
	}
}

// A full uplink nobody reads must not keep the sessions open once their
// connection is given up.
func TestForkClientEndsItsSessionsPastAFullUplink(t *testing.T) {
	pool := NewPool(context.Background(), ClientStrategy{}, nil)
	carriers := make(chan *testCarrier, 1)
	pool.open = func(ctx context.Context) (context.Context, *buf.Link, error) {
		upR, upW := pipe.New(pipe.WithSizeLimit(64))
		downR, downW := pipe.New(pipe.WithoutSizeLimit())
		ctx, cancel := context.WithCancel(ctx)
		carriers <- &testCarrier{ctx: ctx, cancel: cancel, up: upR, down: downW}
		return ctx, &buf.Link{Reader: downR, Writer: upW}, nil
	}
	a := pipeApp(t, pool)
	c := receiveCarrier(t, carriers)
	block := buf.New()
	block.Extend(buf.Size)
	common.Must(a.input.WriteMultiBuffer(buf.MultiBuffer{block})) // fills the uplink
	b := pipeApp(t, pool)
	for deadline := time.Now().Add(5 * time.Second); ; {
		pool.access.Lock()
		admitted := len(pool.workers) == 1 && pool.workers[0].ActiveConnections() == 2
		pool.access.Unlock()
		if admitted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the sibling was not admitted on the same connection")
		}
		time.Sleep(time.Millisecond)
	}
	c.cancel()
	a.waitDispatched(t, "the uploading session")
	b.waitDispatched(t, "its sibling")
}

// heldLog holds the first log record that contains text until resumed.
type heldLog struct {
	text    string
	once    sync.Once
	entered chan struct{}
	resume  chan struct{}
}

func (h *heldLog) Handle(message log.Message) {
	if strings.Contains(message.String(), h.text) {
		h.once.Do(func() { close(h.entered) })
		<-h.resume
	}
}

type discardLog struct{}

func (discardLog) Handle(log.Message) {}

func holdLog(t *testing.T, text string) (*heldLog, func()) {
	h := &heldLog{text: text, entered: make(chan struct{}), resume: make(chan struct{})}
	log.RegisterHandler(h)
	release := sync.OnceFunc(func() { close(h.resume) })
	t.Cleanup(func() { release(); log.RegisterHandler(discardLog{}) })
	return h, release
}

// A log handler takes its time. What ends the connection's reader is
// reported after the sessions have been ended, so that a slow handler does
// not keep them open.
func TestForkClientEndsItsSessionsBeforeItReportsWhatEndedItsReader(t *testing.T) {
	// A status no other test sends picks this carrier's report.
	held, _ := holdLog(t, "unknown status: 123")
	pool, carriers := testPool(t, ClientStrategy{})
	a := pipeApp(t, pool)
	c := receiveCarrier(t, carriers)
	frames := serveFrames(c)
	frameUntil(t, frames, 1, SessionStatusNew, "the session")
	bad := buf.New()
	common.Must((FrameMetadata{SessionID: 1, SessionStatus: 0x7b}).WriteTo(bad))
	common.Must(c.down.WriteMultiBuffer(buf.MultiBuffer{bad}))
	select {
	case <-held.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader did not report the unknown status")
	}
	a.waitDispatched(t, "while the reader's end is being reported")
}

// What stopped an upload is reported after its session has been closed.
func TestForkClientClosesASessionBeforeItReportsItsFailedUpload(t *testing.T) {
	held, _ := holdLog(t, "failed to fetch all input")
	pool, carriers := testPool(t, ClientStrategy{})
	a := pipeApp(t, pool)
	c := receiveCarrier(t, carriers)
	frames := serveFrames(c)
	id := frameUntil(t, frames, 1, SessionStatusNew, "the session").meta.SessionID
	common.Must(a.input.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("data"))}))
	frameUntil(t, frames, id, SessionStatusKeep, "the upload")
	a.input.Interrupt()
	select {
	case <-held.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the failed upload was not reported")
	}
	frameUntil(t, frames, id, SessionStatusEnd, "the END while the failure is being reported")
	a.waitDispatched(t, "while the failed upload is being reported")
}

// What stopped an upload is reported after its session has been dealt with,
// also when a failed connection refused it: held ahead of that, the report
// would keep the application on its upload, with its reply unread.
func TestForkClientDropsARefusedUploadBeforeItReportsIt(t *testing.T) {
	held, _ := holdLog(t, "failed to fetch all input")
	pool, carriers := testPool(t, ClientStrategy{})
	inputReader, input := pipe.New(pipe.WithSizeLimit(0))
	reply, output := pipe.New(pipe.WithSizeLimit(0))
	defer reply.Interrupt()
	// The client is held on the reply, so that the session lasts longer than
	// the upload.
	sink := &heldWriter{Writer: output, writing: make(chan struct{}), resume: make(chan struct{})}
	resume := sync.OnceFunc(func() { close(sink.resume) })
	defer resume()
	a := app{input: input, output: reply, dispatched: dispatchSession(t, pool, &buf.Link{Reader: inputReader, Writer: sink})}
	c := receiveCarrier(t, carriers)
	frameUntil(t, serveFrames(c), 1, SessionStatusNew, "the session")
	for _, frame := range []buf.MultiBuffer{responseFrame(1, "first"), responseFrame(1, "last"), endFrame(1, false)} {
		common.Must(c.down.WriteMultiBuffer(frame))
	}
	<-sink.writing
	c.up.Interrupt()
	sent := make(chan error, 1)
	go func() { sent <- errors.Join(a.upload(4), input.Close()) }()
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the application is held on its upload")
	}
	resume()
	if got := a.readAll(t, "the session"); got != "firstlast" {
		t.Fatalf("the application read %q, want its whole reply %q", got, "firstlast")
	}
	select {
	case <-held.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the refused upload was not reported")
	}
}
