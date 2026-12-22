package reverse_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless/reverse"
)

type discardLog struct{}

func (discardLog) Handle(log.Message) {}

// deafReader is a connection whose close does not wake a read, as gRPC's.
type deafReader struct{ buf.Reader }

// The context of a bridge's connection ends when the bridge's user or its
// inbound is removed. The connection and its sessions end with it at once:
// the endpoint does not read on for them, as it does after a failure.
func TestBridgeConnectionEndsAtOnceWithItsContext(t *testing.T) {
	log.RegisterHandler(discardLog{})
	synctest.Test(t, func(t *testing.T) {
		registered := make(registrations, 1)
		endpoint := reverse.NewPublicEndpoint("reverse", registered)
		defer endpoint.Close()
		downlink, bridge := pipe.New(pipe.WithoutSizeLimit())
		defer bridge.Close()
		connection, remove := context.WithCancel(t.Context())
		accepted := make(chan error, 1)
		go func() {
			accepted <- endpoint.Accept(connection, &buf.Link{Reader: deafReader{downlink}, Writer: buf.Discard})
		}()
		<-registered
		uploaded, _ := pipe.New(pipe.WithoutSizeLimit())
		_, output := pipe.New(pipe.WithoutSizeLimit())
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
			Target: X.TCPDestination(X.LocalHostIP, 80),
		}})
		handled := make(chan error, 1)
		go func() { handled <- endpoint.HandleConnection(ctx, &buf.Link{Reader: uploaded, Writer: output}) }()
		synctest.Wait()

		start := time.Now()
		remove()
		<-accepted
		<-handled
		if took := time.Since(start); took != 0 {
			t.Fatalf("the bridge's connection and its session ended %v after the removal", took)
		}
	})
}
