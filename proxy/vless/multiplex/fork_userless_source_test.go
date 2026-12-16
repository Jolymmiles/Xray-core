package multiplex

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// A connection without a user whose inbound has a source opens sessions;
// the access log entry has no email then (docs/FORK.md). handleStatusNew
// read the email of the missing user and panicked.
func TestServerWorkerServesAConnectionWithoutAUser(t *testing.T) {
	serverUplink, client := forkLinkPair()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Source: net.TCPDestination(net.LocalHostIP, 12345),
	})
	panicked := make(chan any, 1)
	dispatched := make(chan struct{}, 1)
	w := &ServerWorker{
		carrier: newCarrier(ctx, *serverUplink, 60*time.Second, false),
		dispatch: func(ctx context.Context, dest net.Destination, link *buf.Link) error {
			dispatched <- struct{}{}
			return noopDispatch(ctx, dest, link)
		},
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				panicked <- r
			}
		}()
		w.run(ctx, w.handleStatusNew)
	}()
	t.Cleanup(func() { _ = w.Close() })

	frame := buf.New()
	if err := (FrameMetadata{
		SessionID:     1,
		SessionStatus: SessionStatusNew,
		Target:        net.TCPDestination(net.LocalHostIP, 80),
	}).WriteTo(frame); err != nil {
		t.Fatal(err)
	}
	if err := client.Writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
		t.Fatal(err)
	}

	select {
	case r := <-panicked:
		t.Fatalf("handleStatusNew panicked on userless inbound with valid Source: %v", r)
	case <-dispatched:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for handleStatusNew")
	}
}
