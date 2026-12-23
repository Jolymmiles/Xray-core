package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

type returningOutbound struct {
	returned chan struct{}
}

type controlledOutbound struct {
	link     chan *buf.Link
	contexts chan context.Context
}

func (o *controlledOutbound) Process(ctx context.Context, link *buf.Link) error {
	o.link <- link
	if o.contexts != nil {
		o.contexts <- ctx
	}
	<-ctx.Done()
	return ctx.Err()
}

func (o *returningOutbound) Process(context.Context, *buf.Link) error {
	close(o.returned)
	return errors.New("carrier stopped")
}

func TestSingMuxDialerIsolatesCarrierPreface(t *testing.T) {
	outbound := &controlledOutbound{link: make(chan *buf.Link, 1)}
	dialer := newSMUXOutboundDialer(outbound, false)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})
	connection, err := dialer.DialContext(ctx, X.TCPDestination(X.DomainAddress("sp.mux.sing-box.arpa"), 444))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	link := receiveWithin(t, outbound.link, "link")

	if _, err := connection.Write([]byte("preface")); err != nil {
		t.Fatal(err)
	}
	secondWrite := make(chan error, 1)
	go func() {
		_, err := connection.Write([]byte(strings.Repeat("x", 8192)))
		secondWrite <- err
	}()
	select {
	case err := <-secondWrite:
		t.Fatalf("second carrier write was not backpressured before preface consumption: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	first, err := link.Reader.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(first)
	if got := first.String(); got != "preface" {
		t.Fatalf("first carrier payload = %q, want isolated preface", got)
	}
	select {
	case err := <-secondWrite:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("second carrier write did not resume after preface consumption")
	}
}

func TestSingMuxDialerClosesConnectionWhenOutboundReturns(t *testing.T) {
	outbound := &returningOutbound{returned: make(chan struct{})}
	dialer := newSMUXOutboundDialer(outbound, false)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})
	connection, err := dialer.DialContext(ctx, X.TCPDestination(X.DomainAddress("sp.mux.sing-box.arpa"), 444))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	receiveWithin(t, outbound.returned, "return of the outbound")

	result := make(chan error, 1)
	go func() {
		_, err := connection.Read(make([]byte, 1))
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("read error = %v, want closed connection", err)
		}
	case <-time.After(time.Second):
		t.Fatal("connection remained open after outbound returned")
	}
}

func TestSingMuxDialerDoesNotMutateParentOutbound(t *testing.T) {
	outbound := &controlledOutbound{link: make(chan *buf.Link, 1)}
	dialer := newSMUXOutboundDialer(outbound, false)
	original := X.TCPDestination(X.DomainAddress("example.com"), 443)
	metadata := &session.Outbound{Target: original}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{metadata})
	connection, err := dialer.DialContext(ctx, X.TCPDestination(X.DomainAddress("sp.mux.sing-box.arpa"), 444))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	receiveWithin(t, outbound.link, "link")
	if metadata.Target != original {
		t.Fatalf("parent target was mutated to %v", metadata.Target)
	}
}

func TestSingMuxDialerPublishesPhysicalConnectionForBrutal(t *testing.T) {
	outbound := &controlledOutbound{
		link:     make(chan *buf.Link, 1),
		contexts: make(chan context.Context, 1),
	}
	dialer := newSMUXOutboundDialer(outbound, true)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})
	connection, err := dialer.DialContext(ctx, X.TCPDestination(X.DomainAddress("sp.mux.sing-box.arpa"), 444))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	carrierCtx := receiveWithin(t, outbound.contexts, "carrier context")
	controller := smuxCarrierControllerFromContext(carrierCtx)
	if controller == nil {
		t.Fatal("SMUX carrier controller was not installed in the carrier context")
	}
	physical, peer := net.Pipe()
	defer peer.Close()
	setCalled := make(chan struct{})
	var gotConn net.Conn
	var gotRate uint64
	controller.setBrutal = func(conn net.Conn, rate uint64) error {
		gotConn, gotRate = conn, rate
		close(setCalled)
		return nil
	}

	result := make(chan error, 1)
	go func() {
		result <- connection.(interface{ SetBrutal(uint64) error }).SetBrutal(123456)
	}()
	select {
	case err := <-result:
		t.Fatalf("SetBrutal returned before physical publication: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	publishSMUXPhysicalConnection(carrierCtx, physical, nil)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetBrutal did not unblock after physical publication")
	}
	select {
	case <-setCalled:
	case <-time.After(time.Second):
		t.Fatal("physical setter was not called")
	}
	if gotConn != physical || gotRate != 123456 {
		t.Fatalf("setter received conn=%p rate=%d, want conn=%p rate=123456", gotConn, gotRate, physical)
	}
}

func TestSingMuxDialerSetBrutalUnblocksOnDialError(t *testing.T) {
	outbound := &returningOutbound{returned: make(chan struct{})}
	dialer := newSMUXOutboundDialer(outbound, true)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})
	connection, err := dialer.DialContext(ctx, X.TCPDestination(X.DomainAddress("sp.mux.sing-box.arpa"), 444))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	receiveWithin(t, outbound.returned, "return of the outbound")
	result := make(chan error, 1)
	go func() {
		result <- connection.(interface{ SetBrutal(uint64) error }).SetBrutal(123456)
	}()
	select {
	case err := <-result:
		if err == nil || err.Error() != "carrier stopped" {
			t.Fatalf("SetBrutal error = %v, want carrier stopped", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetBrutal remained blocked after dial error")
	}
}

func TestSingMuxDialerSetBrutalUnblocksWhenCarrierCloses(t *testing.T) {
	outbound := &controlledOutbound{link: make(chan *buf.Link, 1)}
	dialer := newSMUXOutboundDialer(outbound, true)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})
	connection, err := dialer.DialContext(ctx, X.TCPDestination(X.DomainAddress("sp.mux.sing-box.arpa"), 444))
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- connection.(interface{ SetBrutal(uint64) error }).SetBrutal(123456)
	}()
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("SetBrutal succeeded without a physical connection")
		}
	case <-time.After(time.Second):
		t.Fatal("SetBrutal remained blocked after carrier close")
	}
}

func TestHandlerTransportPublishesOnlyLatestSuccessfulPhysicalConnection(t *testing.T) {
	physicalOne, peerOne := net.Pipe()
	defer peerOne.Close()
	physicalTwo, peerTwo := net.Pipe()
	defer peerTwo.Close()
	transientErr := errors.New("transient dial failure")
	attempt := 0
	const protocol = "smux-hook-test"
	internet.Transports[protocol] = internet.Transport{
		NewConfig: func() any { return new(proxyman.SenderConfig) },
		NewDialer: internet.DialerFromFunc(func(context.Context, X.Destination, *internet.MemoryStreamConfig) (stat.Connection, error) {
			attempt++
			switch attempt {
			case 1:
				return nil, transientErr
			case 2:
				return physicalOne, nil
			default:
				return physicalTwo, nil
			}
		}),
	}
	t.Cleanup(func() { delete(internet.Transports, protocol) })

	// An outbound without SMUX: it may be the dialerProxy of one with it.
	h := newDialingHandler(t, "plain", &proxyman.SenderConfig{StreamSettings: &internet.StreamConfig{ProtocolName: protocol}})
	waitCtx, cancelWait := context.WithTimeout(context.Background(), time.Second)
	defer cancelWait()
	carrierCtx, cancelCarrier := context.WithCancel(context.Background())
	defer cancelCarrier()
	controller := newSMUXCarrierController(waitCtx, carrierCtx)
	ctx := context.WithValue(waitCtx, smuxCarrierControllerContextKey{}, controller)
	destination := X.TCPDestination(X.DomainAddress("example.com"), 443)

	if _, err := h.Transport.Dial(ctx, destination); !errors.Is(err, transientErr) {
		t.Fatalf("first dial error = %v, want %v", err, transientErr)
	}
	select {
	case <-controller.ready:
		t.Fatal("transient dial error published a terminal result")
	default:
	}
	if conn, err := h.Transport.Dial(ctx, destination); err != nil || conn != physicalOne {
		t.Fatalf("second dial = (%v, %v), want physicalOne", conn, err)
	}
	if conn, err := h.Transport.Dial(ctx, destination); err != nil || conn != physicalTwo {
		t.Fatalf("third dial = (%v, %v), want physicalTwo", conn, err)
	}
	conn, err := controller.waitPhysicalConnection()
	if err != nil {
		t.Fatal(err)
	}
	if conn != physicalTwo {
		t.Fatalf("selected physical connection = %p, want latest %p", conn, physicalTwo)
	}
}

func TestBrutalSMUXGetsTheSocketBehindDialerProxy(t *testing.T) {
	for hops := range 3 {
		t.Run(fmt.Sprintf("hops=%d", hops), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			// The test owns the accepted connection only once it receives
			// it; a connection it did not receive is closed here.
			accepted := make(chan net.Conn)
			stop := make(chan struct{})
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				select {
				case accepted <- conn:
				case <-stop:
					_ = conn.Close()
				}
			}()
			t.Cleanup(func() {
				close(stop)
				_ = listener.Close()
			})

			manager, err := New(context.Background(), &proxyman.OutboundConfig{})
			if err != nil {
				t.Fatal(err)
			}
			internet.InitSystemDialer(nil, manager)
			t.Cleanup(func() { internet.InitSystemDialer(nil, nil) })
			dialerProxy := ""
			for hop := range hops {
				tag := fmt.Sprintf("hop%d", hop)
				handler := newDialingHandler(t, tag, &proxyman.SenderConfig{
					StreamSettings: &internet.StreamConfig{SocketSettings: &internet.SocketConfig{DialerProxy: dialerProxy}},
				})
				if err := manager.AddHandler(context.Background(), handler); err != nil {
					t.Fatal(err)
				}
				dialerProxy = tag
			}
			handler := newDialingHandler(t, "brutal", &proxyman.SenderConfig{
				StreamSettings: &internet.StreamConfig{SocketSettings: &internet.SocketConfig{DialerProxy: dialerProxy}},
				SmuxSettings: &proxyman.SmuxConfig{
					Enabled:  true,
					Protocol: "smux",
					Brutal:   &proxyman.BrutalConfig{Enabled: true, UpBps: 1_000_000, DownBps: 1_000_000},
				},
			})

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			carrier, err := newSMUXOutboundDialer(handler.Proxy, true).DialContext(ctx, X.DestinationFromAddr(listener.Addr()))
			if err != nil {
				t.Fatal(err)
			}
			defer carrier.Close()
			var physical net.Conn
			carrier.(*smuxCarrierConnection).controller.setBrutal = func(conn net.Conn, _ uint64) error {
				physical = conn
				return nil
			}
			if err := carrier.(*smuxCarrierConnection).SetBrutal(1_000_000); err != nil {
				t.Fatalf("the carrier got no socket to set its rate on: %v", err)
			}
			var peer net.Conn
			select {
			case peer = <-accepted:
			case <-time.After(5 * time.Second):
				t.Fatal("the listener took no connection")
			}
			defer peer.Close()
			if got, want := physical.LocalAddr().String(), peer.RemoteAddr().String(); got != want {
				t.Fatalf("the carrier got the connection from %s, want the socket from %s", got, want)
			}
		})
	}
}

// dialingOutbound holds one connection to the target through the transport of
// its handler.
type dialingOutbound struct {
	parent *Handler
}

func (o *dialingOutbound) Process(ctx context.Context, _ *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	conn, err := o.parent.Transport.Dial(ctx, outbounds[len(outbounds)-1].Target)
	if err != nil {
		return err
	}
	defer conn.Close()
	<-ctx.Done()
	return ctx.Err()
}

func newDialingHandler(t *testing.T, tag string, sender *proxyman.SenderConfig) *Handler {
	t.Helper()
	handler, err := NewHandler(context.Background(), &configpb.OutboundHandlerConfig{
		Tag:            tag,
		SenderSettings: serial.ToTypedMessage(sender),
	}, &policy.Instance{}, nil, func(ctx context.Context, _ *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
		return &dialingOutbound{parent: FromContext(ctx)}, nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handler.Close() })
	return handler.(*Handler)
}

func TestSMUXBrutalCarrierMarkerIsOptIn(t *testing.T) {
	for _, brutal := range []bool{false, true} {
		t.Run(fmt.Sprintf("brutal=%t", brutal), func(t *testing.T) {
			outbound := &controlledOutbound{
				link:     make(chan *buf.Link, 1),
				contexts: make(chan context.Context, 1),
			}
			dialer := newSMUXOutboundDialer(outbound, brutal)
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})
			connection, err := dialer.DialContext(ctx, X.TCPDestination(X.DomainAddress("sp.mux.sing-box.arpa"), 444))
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			carrierCtx := receiveWithin(t, outbound.contexts, "carrier context")
			if got := IsSMUXBrutalCarrier(carrierCtx); got != brutal {
				t.Fatalf("IsSMUXBrutalCarrier = %t, want %t", got, brutal)
			}
		})
	}
}

func TestShouldPublishSMUXPhysicalConnectionSkipsDialerProxy(t *testing.T) {
	physical, peer := net.Pipe()
	defer physical.Close()
	defer peer.Close()

	if !shouldPublishSMUXPhysicalConnection(nil, physical, nil) {
		t.Fatal("direct physical connection should be published")
	}
	settings := &internet.MemoryStreamConfig{
		SocketSettings: &internet.SocketConfig{DialerProxy: "nested"},
	}
	if shouldPublishSMUXPhysicalConnection(settings, physical, nil) {
		t.Fatal("DialerProxy redirect result must not overwrite physical publication")
	}
}

// receiveWithin returns the next value of ch, or fails the test if none comes
// within 5 s.
func receiveWithin[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatalf("no %s within 5 s", what)
		var zero T
		return zero
	}
}
