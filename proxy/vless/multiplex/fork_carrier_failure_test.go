package multiplex

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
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
	pool := NewPool(context.Background(), strategy, func(ctx context.Context) (context.Context, *buf.Link, error) {
		upR, upW := pipe.New(pipe.WithoutSizeLimit())
		downR, downW := pipe.New(pipe.WithoutSizeLimit())
		ctx, cancel := context.WithCancel(ctx)
		carriers <- &testCarrier{ctx: ctx, cancel: cancel, up: upR, down: downW}
		return ctx, &buf.Link{Reader: downR, Writer: upW}, nil
	})
	return pool, carriers
}

func tcpOutboundContext() context.Context {
	return outboundContext(net.TCPDestination(net.LocalHostIP, 80))
}

func outboundContext(target net.Destination) context.Context {
	return session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
}

// dispatchSession starts a TCP session on pool and returns its result.
func dispatchSession(t *testing.T, pool *Pool, link *buf.Link) chan error {
	t.Helper()
	return dispatchTo(t, pool, net.TCPDestination(net.LocalHostIP, 80), link)
}

func dispatchTo(t *testing.T, pool *Pool, target net.Destination, link *buf.Link) chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		// The caller owns the application endpoints and ends them as
		// app/proxyman/outbound's Handler.Dispatch does after Process.
		err := Dispatch(outboundContext(target), link, pool.Admit)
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
	pool, carriers := testPool(t, ClientStrategy{MaxInnerConns: 8})
	input, inputWriter := pipe.New(pipe.WithoutSizeLimit())
	defer inputWriter.Close()
	outputReader, output := pipe.New(pipe.WithoutSizeLimit())
	dispatched := dispatchSession(t, pool, &buf.Link{Reader: input, Writer: output})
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

// oneRead puts frames in one buffer, as one TLS record brings them.
func oneRead(frames ...buf.MultiBuffer) buf.MultiBuffer {
	var wire []byte
	for _, frame := range frames {
		for _, b := range frame {
			wire = append(wire, b.Bytes()...)
		}
		buf.ReleaseMulti(frame)
	}
	return buf.MultiBuffer{buf.FromBytes(wire)}
}

// A response the server had sent reaches its session when the connection
// then ends: cleanly, with an error such as another session's failed write,
// or given up by its owner, as at its idle timeout. The frames come one by
// one, or together in the one read that also brings the frame the session's
// application is slow to take (docs/FORK.md).
func TestForkPoolDeliversWhatItsCarrierWroteBeforeEnding(t *testing.T) {
	quietLogs(t)
	ends := map[string]func(t *testing.T, c *testCarrier, other app){
		"clean end": func(_ *testing.T, c *testCarrier, _ app) { common.Must(c.down.Close()) },
		"failure": func(t *testing.T, c *testCarrier, other app) {
			c.up.Interrupt()
			common.Must(other.input.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("refused"))}))
		},
		"given up": func(_ *testing.T, c *testCarrier, _ app) { c.cancel() },
	}
	for how, end := range ends {
		for reads, together := range map[string]bool{"frame by frame": false, "in one read": true} {
			t.Run(how+"/"+reads, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					pool, carriers := testPool(t, ClientStrategy{})
					reader, output := pipe.New()
					sink := &heldWriter{Writer: output, writing: make(chan struct{}), resume: make(chan struct{})}
					resume := sync.OnceFunc(func() { close(sink.resume) })
					defer resume()
					slow := startApp(t, pool, sink, reader)
					c := receiveCarrier(t, carriers)
					defer c.cancel()
					frames := serveFrames(c)
					id := frameUntil(t, frames, 1, SessionStatusNew, "the session").meta.SessionID
					other := pipeApp(t, pool)
					frameUntil(t, frames, 2, SessionStatusNew, "another session")
					worker := pool.workers[0]

					reply := []buf.MultiBuffer{responseFrame(id, "first"), responseFrame(id, "last"), endFrame(id, false)}
					if together {
						reply = []buf.MultiBuffer{oneRead(reply...)}
					}
					for i, frame := range reply {
						common.Must(c.down.WriteMultiBuffer(frame))
						if i == 0 {
							<-sink.writing
						}
					}
					end(t, c, other)
					if how != "clean end" {
						// Only then does the application read on.
						select {
						case <-worker.WaitClosed():
						case <-time.After(5 * time.Second):
							t.Fatal("the connection was not given up while an application does not read")
						}
					}
					resume()
					if got := slow.readAll(t, "the session"); got != "firstlast" {
						t.Fatalf("the application read %q, want %q", got, "firstlast")
					}
					if got := other.readAll(t, "the session without a reply"); got != "" {
						t.Fatalf("the session without a reply read %q", got)
					}
				})
			})
		}
	}
}
