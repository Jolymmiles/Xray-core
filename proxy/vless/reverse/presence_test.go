package reverse_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless/reverse"
	presencefixture "github.com/xtls/xray-core/testing/presence"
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
	registered := make(registrations, 1)
	endpoint := reverse.NewPublicEndpoint("reverse", registered)
	defer endpoint.Close()
	carrierReader, carrierWriter := pipe.New(pipe.WithoutSizeLimit())
	_, peerWriter := pipe.New(pipe.WithoutSizeLimit())
	defer common.Close(carrierWriter)
	accepted := make(chan error, 1)
	scope := fixture.Scope(t, email, "192.0.2.44")
	go func() {
		accepted <- endpoint.AcceptWithPresence(context.Background(), &buf.Link{Reader: carrierReader, Writer: peerWriter}, scope)
	}()
	select {
	case <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("the endpoint did not register the bridge's connection")
	}

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: X.TCPDestination(X.DomainAddress("public.example"), 443),
	}})
	for index := range 1000 {
		requestReader, requestWriter := pipe.New(pipe.WithoutSizeLimit())
		_, responseWriter := pipe.New(pipe.WithoutSizeLimit())
		link := &buf.Link{Reader: requestReader, Writer: responseWriter}
		// HandleConnection serves the session until it ends; the bridge's
		// connection is registered, so the first call takes it.
		handled := make(chan error, 1)
		go func() { handled <- endpoint.HandleConnection(ctx, link) }()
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
	// The bridge closes its connection: the endpoint serves it to a clean end.
	common.Must(carrierWriter.Close())
	expectBridgesEnd(t, accepted, 1)
}

// expectBridgesEnd waits for n bridge connections to end without an error.
func expectBridgesEnd(t *testing.T, accepted chan error, n int) {
	t.Helper()
	for range n {
		select {
		case err := <-accepted:
			if err != nil {
				t.Fatalf("a bridge's connection ended with %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a bridge's connection did not end after the bridge closed it")
		}
	}
}

// registrations is an observatory that the endpoint asks to check its
// connections each time it has registered one.
type registrations chan struct{}

func (registrations) Start() error { return nil }
func (registrations) Close() error { return nil }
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
	accepted := make(chan error, 2)
	var carrierWriters []*pipe.Writer
	for _, ip := range []string{"192.0.2.10", "198.51.100.20"} {
		carrierReader, carrierWriter := pipe.New(pipe.WithoutSizeLimit())
		_, peerWriter := pipe.New(pipe.WithoutSizeLimit())
		defer common.Close(carrierWriter)
		carrierWriters = append(carrierWriters, carrierWriter)
		scope := fixture.Scope(t, email, ip)
		go func() {
			accepted <- endpoint.AcceptWithPresence(context.Background(), &buf.Link{Reader: carrierReader, Writer: peerWriter}, scope)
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
	// open starts a data session and returns a function that ends it and
	// checks that it ended without an error.
	open := func(want ...string) func() {
		requestReader, requestWriter := pipe.New(pipe.WithoutSizeLimit())
		_, responseWriter := pipe.New(pipe.WithoutSizeLimit())
		handled := make(chan error, 1)
		go func() {
			handled <- endpoint.HandleConnection(ctx, &buf.Link{Reader: requestReader, Writer: responseWriter})
		}()
		fixture.WaitIPs(t, email, want...)
		return func() {
			common.Must(requestWriter.Close())
			select {
			case err := <-handled:
				if err != nil {
					t.Fatalf("the data session ended with %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the data session did not end")
			}
		}
	}
	closeFirst := open("192.0.2.10")
	closeSecond := open("192.0.2.10", "198.51.100.20")
	closeFirst()
	fixture.WaitIPs(t, email, "198.51.100.20")
	closeSecond()
	fixture.WaitIPs(t, email)
	select {
	case err := <-accepted:
		t.Fatalf("a bridge's connection ended: %v", err)
	default:
	}
	for _, w := range carrierWriters {
		common.Must(w.Close())
	}
	expectBridgesEnd(t, accepted, 2)
}
