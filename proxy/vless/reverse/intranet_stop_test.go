package reverse

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// The stop function of StartIntranet returns only once the loop has ended,
// with an open in progress, so a removed VLESS reverse outbound owns no
// work after Handler.Close (docs/FORK.md). Upstream's returns a bare
// context.CancelFunc.
func TestStartIntranetStopWaitsForAnOpenInProgress(t *testing.T) {
	opened := make(chan struct{})
	release := make(chan struct{})
	exited := make(chan struct{})
	stop := StartIntranet(context.Background(), func(context.Context, net.Destination, *buf.Link) error { return nil },
		func(ctx context.Context) (context.Context, *buf.Link, error) {
			defer close(exited)
			close(opened)
			<-ctx.Done()
			<-release
			return nil, nil, ctx.Err()
		})
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the intranet did not open a carrier")
	}
	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		close(release)
		t.Fatal("stop returned while the open was still cleaning up")
	case <-time.After(time.Second):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return after the open ended")
	}
	select {
	case <-exited:
	default:
		t.Fatal("stop returned before the open did")
	}
}
