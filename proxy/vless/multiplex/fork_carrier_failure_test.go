package multiplex

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Ported from the fork's common/mux/client_carrier_failure_test.go
// (docs/FORK.md, a Mux.Cool client worker ends its sessions when its carrier
// returns and delivers first what the carrier had written).
//
// In the old engine the carrier was an outbound's Process writing into a
// pipe the worker read. Here the pool's open function returns the physical
// link itself; the test plays the server on the other end of it.

type testCarrier struct {
	ctx    context.Context
	cancel context.CancelFunc
	// The server's side: it reads the client's frames from up and writes
	// its own into down.
	up   *pipe.Reader
	down *pipe.Writer
}

// testPool returns a pool whose every physical connection is handed to the
// test through carriers.
func testPool(t *testing.T, strategy ClientStrategy) (*Pool, chan *testCarrier) {
	carriers := make(chan *testCarrier, 4)
	pool := NewPool(context.Background(), strategy, func(ctx context.Context) (context.Context, *transport.Link, error) {
		upR, upW := pipe.New(pipe.WithoutSizeLimit())
		downR, downW := pipe.New(pipe.WithoutSizeLimit())
		ctx, cancel := context.WithCancel(ctx)
		carriers <- &testCarrier{ctx: ctx, cancel: cancel, up: upR, down: downW}
		return ctx, &transport.Link{Reader: downR, Writer: upW}, nil
	})
	return pool, carriers
}

func tcpOutboundContext() context.Context {
	return session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.LocalHostIP, 80),
	}})
}

// dispatchSession starts a session on pool and returns when it is admitted.
func dispatchSession(t *testing.T, pool *Pool, link *transport.Link) chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		// The caller owns the application endpoints and ends them as
		// app/proxyman/outbound's Handler.Dispatch does after Process.
		err := Dispatch(tcpOutboundContext(), link, pool.Admit)
		var deferred interface{ DeferWriterClose() bool }
		switch {
		case errors.As(err, &deferred) && deferred.DeferWriterClose():
			go common.Close(link.Writer)
		case err != nil:
			common.Interrupt(link.Writer)
		default:
			common.Close(link.Writer)
		}
		common.Interrupt(link.Reader)
		done <- err
	}()
	return done
}

func receiveCarrier(t *testing.T, carriers chan *testCarrier) *testCarrier {
	t.Helper()
	select {
	case c := <-carriers:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("the pool opened no connection")
		return nil
	}
}

// openingSessionID reads the client's first frame and returns its session.
func openingSessionID(t *testing.T, c *testCarrier) uint16 {
	t.Helper()
	reader := &buf.BufferedReader{Reader: c.up}
	var meta FrameMetadata
	if err := meta.Unmarshal(reader, false); err != nil {
		t.Fatal(err)
	}
	if meta.SessionStatus != SessionStatusNew {
		t.Fatalf("the first frame has status %d, want a new session", meta.SessionStatus)
	}
	go func() { // Drain what follows so that the client never blocks.
		for {
			mb, err := reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if err != nil {
				return
			}
		}
	}()
	return meta.SessionID
}

func responseFrame(id uint16, text string) buf.MultiBuffer {
	frame := buf.New()
	common.Must((FrameMetadata{SessionID: id, SessionStatus: SessionStatusKeep, Option: OptionData}).WriteTo(frame))
	common.Must2(frame.Write([]byte{byte(len(text) >> 8), byte(len(text))}))
	return buf.MultiBuffer{frame, buf.FromBytes([]byte(text))}
}

// A session ends when its connection fails. Left open, its client waits for
// a reply that cannot come.
func TestForkPoolEndsSessionsWhenCarrierFails(t *testing.T) {
	pool, carriers := testPool(t, ClientStrategy{MaxConcurrency: 8})
	input, inputWriter := pipe.New(pipe.WithoutSizeLimit())
	defer inputWriter.Close()
	outputReader, output := pipe.New(pipe.WithoutSizeLimit())
	dispatched := dispatchSession(t, pool, &transport.Link{Reader: input, Writer: output})
	c := receiveCarrier(t, carriers)
	openingSessionID(t, c)
	c.down.Interrupt() // the connection resets

	ended := make(chan error, 1)
	go func() {
		_, err := outputReader.ReadMultiBuffer()
		ended <- err
	}()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("the session's downlink delivered data after its carrier failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session downlink still open 5s after the carrier failed")
	}
	select {
	case <-dispatched:
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not return after the carrier failed")
	}
}

// heldWriter holds its first write until resumed: an application that reads
// slowly, so that the client is still delivering one frame while the rest
// arrive and the connection ends.
type heldWriter struct {
	*pipe.Writer
	first   sync.Once
	writing chan struct{}
	resume  chan struct{}
}

func (w *heldWriter) WriteMultiBuffer(data buf.MultiBuffer) error {
	w.first.Do(func() { close(w.writing); <-w.resume })
	return w.Writer.WriteMultiBuffer(data)
}

// A response the server had sent reaches its session when the connection
// then ends cleanly. The old engine also delivered what its carrier had read
// into the pipe before the outbound gave the connection up; this engine
// reads the connection itself, so what it has read is delivered already and
// what it has not is still in the socket (docs/FORK.md).
func TestForkPoolDeliversWhatItsCarrierWroteBeforeEnding(t *testing.T) {
	for name, fail := range map[string]bool{"clean end": false} {
		t.Run(name, func(t *testing.T) {
			pool, carriers := testPool(t, ClientStrategy{})
			input, inputWriter := pipe.New()
			defer inputWriter.Close()
			reader, output := pipe.New()
			sink := &heldWriter{Writer: output, writing: make(chan struct{}), resume: make(chan struct{})}
			resume := sync.OnceFunc(func() { close(sink.resume) })
			defer resume()
			dispatchSession(t, pool, &transport.Link{Reader: input, Writer: sink})
			c := receiveCarrier(t, carriers)
			id := openingSessionID(t, c)

			common.Must(c.down.WriteMultiBuffer(responseFrame(id, "first")))
			select {
			case <-sink.writing:
			case <-time.After(5 * time.Second):
				t.Fatal("the first frame was not delivered")
			}
			common.Must(c.down.WriteMultiBuffer(responseFrame(id, "last")))
			end := buf.New()
			common.Must((FrameMetadata{SessionID: id, SessionStatus: SessionStatusEnd}).WriteTo(end))
			common.Must(c.down.WriteMultiBuffer(buf.MultiBuffer{end}))
			if fail {
				pool.access.Lock()
				worker := pool.workers[0]
				pool.access.Unlock()
				c.cancel()
				select {
				case <-worker.WaitClosed():
				case <-time.After(5 * time.Second):
					t.Fatal("the connection did not end after its context did")
				}
			} else {
				common.Must(c.down.Close())
			}
			resume()

			type read struct {
				data []byte
				err  error
			}
			done := make(chan read, 1)
			go func() {
				data, err := io.ReadAll(&buf.BufferedReader{Reader: reader})
				done <- read{data, err}
			}()
			select {
			case got := <-done:
				if got.err != nil && !errors.Is(got.err, io.EOF) || string(got.data) != "firstlast" {
					t.Fatalf("the application read %q (%v), want %q", got.data, got.err, "firstlast")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the session did not end after its carrier did")
			}
		})
	}
}
