package multiplex

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// heldCounter holds the uplink count of a two-byte packet until release
// closes, which holds that packet's accept.
type heldCounter struct{ entered, release chan struct{} }

func (*heldCounter) Value() int64    { return 0 }
func (*heldCounter) Set(int64) int64 { return 0 }
func (c *heldCounter) Add(n int64) int64 {
	if n == 2 {
		close(c.entered)
		<-c.release
	}
	return 0
}

// A rebind whose flow's dispatch fails while it starts, and whose key
// another flow holds by then, is not retried: it ends its session with an
// END that carries the error option, which its peer waits for
// (docs/FORK.md). It was removed with no END.
func TestXUDPRebindReplacedDuringItsRestartSendsItsEND(t *testing.T) {
	ctx := session.ContextWithInbound(t.Context(), &session.Inbound{User: vlessUser("a", "11111111-1111-1111-1111-111111111111")})
	id := newGlobalID()
	open := func(dispatch func(context.Context, net.Destination, *buf.Link) error) (*ServerWorker, *buf.Link) {
		a, b := forkLinkPair()
		w := NewServerWorker(ctx, dispatch, a)
		t.Cleanup(func() {
			common.Close(b.Writer)
			w.Close()
			select {
			case <-w.WaitClosed():
			case <-time.After(time.Second):
				t.Error("close stalled")
			}
		})
		return w, b
	}
	t.Cleanup(func() { sweepXUDP(time.Now().Add(2 * time.Minute)) })
	counter := &heldCounter{make(chan struct{}), make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(counter.release) })
	defer unblock()
	reject := make(chan struct{})
	fail := sync.OnceFunc(func() { close(reject) })
	defer fail()
	set := make(chan struct{})
	first, l1 := open(func(ctx context.Context, dest net.Destination, l *buf.Link) error {
		l.Reader.(*inboundFlow).SetUplinkCounter(counter)
		close(set)
		<-reject
		return errors.New("route failed")
	})
	common.Must(l1.Writer.WriteMultiBuffer(xudpOpening(1, id, xudpTarget, "a")))
	waitXUDPBindings(t, id, "initial", openOn(first, 1))
	select {
	case <-set:
	case <-time.After(2 * time.Second):
		t.Fatal("counter not bound")
	}
	second, l2 := open(func(context.Context, net.Destination, *buf.Link) error { return nil })
	second.writeMutex.Lock()
	defer second.writeMutex.Unlock()
	common.Must(l2.Writer.WriteMultiBuffer(xudpOpening(2, id, xudpTarget, "bb")))
	select {
	case <-counter.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("no rebind")
	}
	fail()
	waitXUDPBindings(t, id, "old dispatch removed")
	third, l3 := open(func(context.Context, net.Destination, *buf.Link) error { return nil })
	common.Must(l3.Writer.WriteMultiBuffer(xudpOpening(3, id, xudpTarget, "c")))
	waitXUDPBindings(t, id, "replacement", openOn(third, 3))
	unblock()
	common.Must(l2.Writer.WriteMultiBuffer(xudpOpening(4, newGlobalID(), xudpTarget, "d")))
	until := time.Now().Add(2 * time.Second)
	for second.ActiveConnections() != 1 && !second.Closed() && time.Now().Before(until) {
		runtime.Gosched()
	}
	second.RLock()
	defer second.RUnlock()
	if second.Closed() || second.active != 1 {
		t.Fatal("carrier did not advance")
	}
	if end := second.ready[2]; end == nil || !end.endFailed {
		t.Fatalf("id 2 no pending failure END, registered=%v, next active=%d", second.sessions[2] != nil, second.active)
	}
}
