package multiplex

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
)

// A server worker ends its sessions before it reports what ended its reader
// (docs/FORK.md), also while interrupting its link takes its time: the
// report used to start as soon as the connection was cancelled, while the
// sessions were still registered.
func TestForkServerEndsItsSessionsBeforeItReportsWhatEndedItsReader(t *testing.T) {
	// The handler is global: a status no other test sends picks this
	// carrier's report out of those of carriers that earlier tests left.
	log, releaseLog := holdLog(t, "unknown status: 125")
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	held := &heldInterruptReader{Reader: reader, entered: make(chan struct{}), release: make(chan struct{})}
	dispatched := make(chan struct{}, 1)
	w := NewServerWorker(context.Background(), func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		dispatched <- struct{}{}
		return noopDispatch(ctx, dest, link)
	}, &buf.Link{Reader: held, Writer: buf.Discard})
	defer func() {
		releaseLog()
		close(held.release)
		common.Close(writer)
		w.Close()
		select {
		case <-w.WaitClosed():
		case <-time.After(5 * time.Second):
			t.Error("the worker did not stop")
		}
	}()
	put := func(meta FrameMetadata) {
		frame := buf.New()
		common.Must(meta.WriteTo(frame))
		common.Must(writer.WriteMultiBuffer(buf.MultiBuffer{frame}))
	}
	put(FrameMetadata{SessionStatus: SessionStatusNew, SessionID: 1, Target: net.TCPDestination(net.DomainAddress("example.com"), 80)})
	select {
	case <-dispatched:
	case <-time.After(5 * time.Second):
		t.Fatal("the session was not dispatched")
	}
	put(FrameMetadata{SessionID: 1, SessionStatus: 0x7d})
	select {
	case <-log.entered:
		if n := w.ActiveConnections(); n != 0 {
			t.Fatalf("the reader's end was reported with %d live sessions", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reader's end was not reported while the link's interrupt was held")
	}
}
