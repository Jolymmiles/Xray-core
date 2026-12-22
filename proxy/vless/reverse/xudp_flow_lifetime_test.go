package reverse_test

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vless/reverse"
)

// An XUDP flow outlives the connection that opened it, so the public endpoint
// takes it to a bridge also when that connection has closed by then.
func TestPublicEndpointTakesAnXUDPFlowAfterItsConnectionClosed(t *testing.T) {
	registered := make(registrations, 1)
	endpoint := reverse.NewPublicEndpoint("reverse", registered)
	defer endpoint.Close()
	carrierReader, carrierWriter := pipe.New(pipe.WithoutSizeLimit())
	bridge, toBridge := pipe.New(pipe.WithoutSizeLimit())
	accepted := make(chan error, 1)
	go func() {
		accepted <- endpoint.Accept(context.Background(), &buf.Link{Reader: carrierReader, Writer: toBridge})
	}()
	select {
	case <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("the endpoint did not register the bridge's connection")
	}

	target := X.UDPDestination(X.IPAddress([]byte{192, 0, 2, 53}), 53)
	ctx, cancel := context.WithCancel(context.Background())
	closed := make(chan struct{})
	uplink, client := pipe.New(pipe.WithoutSizeLimit())
	worker := multiplex.NewServerWorker(ctx, func(ctx context.Context, dest X.Destination, link *buf.Link) error {
		<-closed
		endpoint.Dispatch(session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: dest}}), link)
		return nil
	}, &buf.Link{Reader: uplink, Writer: buf.Discard})
	var globalID [8]byte
	common.Must2(rand.Read(globalID[:]))
	query := buf.FromBytes([]byte("query"))
	query.UDP = &target
	common.Must(xudp.NewPacketWriter(client, target, globalID).WriteMultiBuffer(buf.MultiBuffer{query}))
	for deadline := time.Now().Add(5 * time.Second); worker.ActiveConnections() != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the flow did not open")
		}
	}
	// The inbound ends the connection's context after its worker.
	worker.Close()
	<-worker.WaitClosed()
	cancel()
	close(closed)

	got := make(chan string, 1)
	go func() {
		defer close(got)
		frames := &buf.BufferedReader{Reader: bridge}
		for {
			var meta multiplex.FrameMetadata
			if meta.Unmarshal(frames, true) != nil {
				return
			}
			var payload []byte
			if meta.Option.Has(multiplex.OptionData) {
				var size [2]byte
				if _, err := io.ReadFull(frames, size[:]); err != nil {
					return
				}
				payload = make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(frames, payload); err != nil {
					return
				}
			}
			if meta.SessionStatus == multiplex.SessionStatusNew && meta.Target == target {
				got <- string(payload)
				return
			}
		}
	}()
	select {
	case payload := <-got:
		if payload != "query" {
			t.Fatalf("the bridge got the flow with %q, want its first packet", payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the bridge did not get the flow")
	}
	common.Must(carrierWriter.Close())
	expectBridgesEnd(t, accepted, 1)
}
