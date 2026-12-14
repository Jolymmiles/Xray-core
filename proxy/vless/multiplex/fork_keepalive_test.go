package multiplex

import (
	"context"
	"io"
	stdnet "net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

// Ported from the fork's common/mux server_test.go. An XHTTP inbound whose
// xhttpSettings set muxKeepAliveSecs asks the Mux.Cool server to poke a
// downlink that has fallen silent with a KeepAlive frame, padded per
// muxKeepAliveBytes (docs/FORK.md).

// keepAliveConn asks for a KeepAlive and reports its downlink as long silent,
// so that a worker pokes it at once.
type keepAliveConn struct {
	stdnet.Conn
	bytesFrom, bytesTo int32
}

func (c keepAliveConn) MuxKeepAlive() (int32, int32)      { return 1, 1 }
func (c keepAliveConn) MuxKeepAliveBytes() (int32, int32) { return c.bytesFrom, c.bytesTo }
func (c keepAliveConn) DownlinkIdle() time.Duration       { return time.Hour }

func keepAliveContext(conn stdnet.Conn) context.Context {
	return session.ContextWithInbound(context.Background(), &session.Inbound{Conn: conn})
}

func TestForkServerWorkerKeepAlive(t *testing.T) {
	for _, padding := range [][2]int32{{0, 0}, {50, 400}, {10000, 20000}} {
		uplink, downlink := forkLinkPair()
		worker := NewServerWorker(keepAliveContext(keepAliveConn{bytesFrom: padding[0], bytesTo: padding[1]}), noopDispatch, uplink)
		defer worker.Close()

		mb, err := downlink.Reader.(buf.TimeoutReader).ReadMultiBufferTimeout(5 * time.Second)
		if err != nil {
			t.Fatal(padding, " no KeepAlive within 5s: ", err)
		}
		if mb.Len() > buf.Size {
			t.Fatal(padding, " frame does not fit one buffer: ", mb.Len())
		}
		reader := &buf.BufferedReader{Reader: &buf.MultiBufferContainer{MultiBuffer: mb}}
		var meta FrameMetadata
		common.Must(meta.Unmarshal(reader, false))
		if meta.SessionStatus != SessionStatusKeepAlive {
			t.Fatal(padding, " unexpected status: ", meta.SessionStatus)
		}
		if got := meta.Option.Has(OptionData); got != (padding[1] > 0) {
			t.Fatal(padding, " unexpected data flag: ", got)
		}
	}
}

// A connection that asks for nothing gets no KeepAlive.
func TestForkServerWorkerSendsNoKeepAliveUnasked(t *testing.T) {
	uplink, downlink := forkLinkPair()
	worker := NewServerWorker(keepAliveContext(&stdnet.TCPConn{}), noopDispatch, uplink)
	defer worker.Close()
	got := make(chan error, 1)
	go func() {
		mb, err := downlink.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("the worker wrote to a downlink that asked for no KeepAlive (%v)", err)
	case <-time.After(2500 * time.Millisecond):
	}
}

// busyConn asks for a KeepAlive but never reports its downlink as silent, and
// tells each time the worker checks.
type busyConn struct {
	stdnet.Conn
	checked chan struct{}
}

func (c busyConn) MuxKeepAlive() (int32, int32)      { return 1, 1 }
func (c busyConn) MuxKeepAliveBytes() (int32, int32) { return 0, 0 }
func (c busyConn) DownlinkIdle() time.Duration {
	select {
	case c.checked <- struct{}{}:
	default:
	}
	return 0
}

func TestForkServerWorkerKeepAliveStopsWithWorker(t *testing.T) {
	uplink, _ := forkLinkPair()
	conn := busyConn{checked: make(chan struct{}, 1)}
	worker := NewServerWorker(keepAliveContext(conn), noopDispatch, uplink)

	<-conn.checked
	worker.Close()
	select {
	case <-conn.checked: // a check that was already under way
	default:
	}
	select {
	case <-conn.checked:
		t.Fatal("KeepAlive loop still runs after the worker closed")
	case <-time.After(2500 * time.Millisecond):
	}
}

// pausedConn reports its downlink as long silent, but holds each check until
// the test releases it, so that a test can close the worker in between.
type pausedConn struct {
	stdnet.Conn
	checking chan struct{}
	resume   chan struct{}
}

func (c pausedConn) MuxKeepAlive() (int32, int32)      { return 1, 1 }
func (c pausedConn) MuxKeepAliveBytes() (int32, int32) { return 0, 0 }
func (c pausedConn) DownlinkIdle() time.Duration {
	c.checking <- struct{}{}
	<-c.resume
	return time.Hour
}

// linkWriter accepts writes the way a VLESS link writer does: it cannot be
// interrupted. With writing set, it holds each write until release closes.
type linkWriter struct {
	writes  atomic.Int32
	writing chan struct{}
	release chan struct{}
}

func (w *linkWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	w.writes.Add(1)
	if w.writing != nil {
		w.writing <- struct{}{}
		<-w.release
	}
	return nil
}

// idleReader is an uplink that sends nothing and, like a connection, keeps
// reading through Interrupt; the test ends it by closing eof.
type idleReader struct{ eof chan struct{} }

func (r idleReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	<-r.eof
	return nil, io.EOF
}

// quietLogs discards log records for the rest of the test. The default
// logger starts a goroutine that waits on channels made outside a synctest
// bubble.
func quietLogs(t *testing.T) {
	log.RegisterHandler(discardLog{})
	t.Cleanup(func() { log.RegisterHandler(discardLog{}) })
}

// A worker that is closing must not get a KeepAlive frame, even when the
// loop was already checking the downlink as Close began.
func TestForkServerWorkerKeepAliveSkipsClosingWorker(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		reader := idleReader{eof: make(chan struct{})}
		defer close(reader.eof)
		writer := &linkWriter{}
		conn := pausedConn{checking: make(chan struct{}), resume: make(chan struct{})}
		worker := NewServerWorker(keepAliveContext(conn), noopDispatch, &transport.Link{Reader: reader, Writer: writer})

		<-conn.checking
		go worker.Close()
		synctest.Wait()
		close(conn.resume)
		<-worker.WaitClosed()
		synctest.Wait()
		if n := writer.writes.Load(); n != 0 {
			t.Fatalf("KeepAlive wrote %d frame(s) to a worker that was closing", n)
		}
	})
}

// Close must not wait for a KeepAlive write stuck on a link it cannot
// interrupt, such as a VLESS writer whose client stopped reading: shutdown
// would then last as long as the stalled connection.
func TestForkServerWorkerCloseDoesNotWaitForStuckKeepAliveWrite(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		reader := idleReader{eof: make(chan struct{})}
		defer close(reader.eof)
		writer := &linkWriter{writing: make(chan struct{}), release: make(chan struct{})}
		defer close(writer.release)
		worker := NewServerWorker(keepAliveContext(keepAliveConn{}), noopDispatch, &transport.Link{Reader: reader, Writer: writer})

		<-writer.writing
		go worker.Close()
		synctest.Wait()
		select {
		case <-worker.WaitClosed():
		default:
			t.Error("Close is still waiting for a KeepAlive write stuck on the link")
		}
	})
}
