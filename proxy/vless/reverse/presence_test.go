package reverse_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/proxy/vless/reverse"
	presencefixture "github.com/xtls/xray-core/testing/presence"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
	"google.golang.org/protobuf/proto"
)

// Ported from the fork's common/mux TestRVSClientWorkerThousandSlotsEndAtZero,
// a structural presence release gate (testing/release/structural_presence.sh).
// Each data session the public endpoint opens on a bridge's connection counts
// the bridge's user online while it lasts: a thousand sessions that each end
// leave no one online.
func TestRVSThousandSlotsEndAtZero(t *testing.T) {
	const email = "slots@example.com"
	fixture := presencefixture.New(t)
	endpoint := reverse.NewPublicEndpoint("reverse", nil)
	defer endpoint.Close()
	carrierReader, carrierWriter := pipe.New(pipe.WithoutSizeLimit())
	_, peerWriter := pipe.New(pipe.WithoutSizeLimit())
	defer common.Close(carrierWriter)
	accepted := make(chan error, 1)
	go func() {
		accepted <- endpoint.AcceptWithPresence(context.Background(), &transport.Link{Reader: carrierReader, Writer: peerWriter}, fixture.Scope(t, email, "192.0.2.44"))
	}()

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: X.TCPDestination(X.DomainAddress("public.example"), 443),
	}})
	for index := range 1000 {
		requestReader, requestWriter := pipe.New(pipe.WithoutSizeLimit())
		_, responseWriter := pipe.New(pipe.WithoutSizeLimit())
		link := &transport.Link{Reader: requestReader, Writer: responseWriter}
		// HandleConnection serves the session until it ends. The endpoint
		// takes sessions once AcceptWithPresence has registered the bridge's
		// connection.
		handled := make(chan error, 1)
		go func() {
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
				err := endpoint.HandleConnection(ctx, link)
				if err == nil || index > 0 || time.Now().After(deadline) {
					handled <- err
					return
				}
			}
		}()
		fixture.WaitIPs(t, email, "192.0.2.44")
		common.Must(requestWriter.Close())
		select {
		case err := <-handled:
			if err != nil {
				t.Fatalf("slot %d: %v", index, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("slot %d did not end", index)
		}
		fixture.WaitIPs(t, email)
	}
	select {
	case err := <-accepted:
		t.Fatalf("the bridge's connection ended: %v", err)
	default:
	}
}

// registrations is an observatory that the endpoint asks to check its
// connections each time it has registered one.
type registrations chan struct{}

func (registrations) Type() interface{} { return extension.ObservatoryType() }
func (registrations) Start() error      { return nil }
func (registrations) Close() error      { return nil }
func (registrations) GetObservation(context.Context) (proto.Message, error) {
	return nil, nil
}
func (r registrations) Check([]string) { r <- struct{}{} }

// Ported from the fork's common/mux TestRVSClientWorkersUseSelectedCarrierScope.
// A data session counts the IP of the bridge connection that carries it: with
// two connections of one user, a session on each counts both IPs.
func TestRVSSlotCountsTheIPOfItsCarrier(t *testing.T) {
	const email = "carriers@example.com"
	fixture := presencefixture.New(t)
	registered := make(registrations, 2)
	endpoint := reverse.NewPublicEndpoint("reverse", registered)
	defer endpoint.Close()
	// The endpoint gives a session to the connection with the fewest, the
	// first registered on a tie.
	for _, ip := range []string{"192.0.2.10", "198.51.100.20"} {
		carrierReader, carrierWriter := pipe.New(pipe.WithoutSizeLimit())
		_, peerWriter := pipe.New(pipe.WithoutSizeLimit())
		defer common.Close(carrierWriter)
		go func() {
			_ = endpoint.AcceptWithPresence(context.Background(), &transport.Link{Reader: carrierReader, Writer: peerWriter}, fixture.Scope(t, email, ip))
		}()
		select {
		case <-registered:
		case <-time.After(5 * time.Second):
			t.Fatal("the endpoint did not register the bridge's connection from ", ip)
		}
	}

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: X.TCPDestination(X.DomainAddress("public.example"), 443),
	}})
	open := func(want ...string) func() {
		requestReader, requestWriter := pipe.New(pipe.WithoutSizeLimit())
		_, responseWriter := pipe.New(pipe.WithoutSizeLimit())
		go func() {
			_ = endpoint.HandleConnection(ctx, &transport.Link{Reader: requestReader, Writer: responseWriter})
		}()
		fixture.WaitIPs(t, email, want...)
		return func() { common.Must(requestWriter.Close()) }
	}
	closeFirst := open("192.0.2.10")
	closeSecond := open("192.0.2.10", "198.51.100.20")
	closeFirst()
	fixture.WaitIPs(t, email, "198.51.100.20")
	closeSecond()
	fixture.WaitIPs(t, email)
}
