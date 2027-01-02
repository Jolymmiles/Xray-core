package outbound

import (
	"context"
	"errors"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/singmux"
)

// After SMUX, Dispatch ends the reader and writer it was given, not the UDP
// endpoint override wrappers it put on them (docs/FORK.md).

type refusingSMUXDialer struct{}

func (refusingSMUXDialer) DialContext(context.Context, net.Destination) (stdnet.Conn, error) {
	return nil, errors.New("no SMUX carrier")
}

type servingSMUXDialer struct{ service *singmux.Service }

func (d servingSMUXDialer) DialContext(context.Context, net.Destination) (stdnet.Conn, error) {
	client, server := stdnet.Pipe()
	go func() { _ = d.service.NewConnection(context.Background(), server) }()
	return client, nil
}

// echoDispatcher answers each datagram with itself.
type echoDispatcher struct{}

func (echoDispatcher) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	return nil, io.ErrClosedPipe
}

func (echoDispatcher) DispatchLink(_ context.Context, _ net.Destination, link *buf.Link) error {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			return err
		}
		if err := link.Writer.WriteMultiBuffer(mb); err != nil {
			return err
		}
	}
}

// endRecorder records how the link it stands for ended.
type endRecorder struct {
	buf.Reader
	buf.Writer
	written                     chan struct{}
	interrupted, closed, writes int
}

func (r *endRecorder) WriteMultiBuffer(mb buf.MultiBuffer) error {
	err := r.Writer.WriteMultiBuffer(mb)
	if err == nil && r.writes == 0 {
		close(r.written)
	}
	r.writes++
	return err
}

func (r *endRecorder) Interrupt() {
	r.interrupted++
	common.Interrupt(r.Reader)
	common.Interrupt(r.Writer)
}

func (r *endRecorder) Close() error {
	r.closed++
	return common.Close(r.Writer)
}

func rewrittenUDPContext(t *testing.T) (context.Context, net.Destination, net.Destination) {
	target := net.UDPDestination(net.LocalHostIP, 53)
	original := net.UDPDestination(net.DomainAddress("dns.example"), 53)
	ctx, cancel := context.WithTimeout(session.ContextWithOutbound(t.Context(), &session.Outbound{Target: target, OriginalTarget: original}), 5*time.Second)
	t.Cleanup(cancel)
	return ctx, target, original
}

// A failed open interrupts the reader, which returns what it holds, and
// interrupts the writer, as a failed Process does: the inbound sees the
// downlink aborted, not a clean end. Through the wrappers neither happened.
func TestSMUXFailedOpenEndsTheLinkBehindTheEndpointOverride(t *testing.T) {
	client, err := singmux.NewClient(singmux.Options{Protocol: "smux", Dialer: refusingSMUXDialer{}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, _, _ := rewrittenUDPContext(t)
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	_, downlink := pipe.New(pipe.WithoutSizeLimit())
	uplink := &endRecorder{Reader: reader, Writer: writer, written: make(chan struct{})}
	reply := &endRecorder{Writer: downlink, written: make(chan struct{})}
	(&Handler{Ctx: context.Background(), Proxy: stubOutbound{}, smux: client}).Dispatch(ctx, &buf.Link{Reader: uplink, Writer: reply})
	if uplink.interrupted != 1 || reply.closed != 0 || reply.interrupted != 1 {
		t.Fatalf("reader interrupted %d times, writer closed %d and interrupted %d times; want 1, 0, 1", uplink.interrupted, reply.closed, reply.interrupted)
	}
}

// A clean end closes the writer: a reply the carrier already queued stays
// readable. Interrupting the writer through the wrapper dropped it.
func TestSMUXCleanEndKeepsAQueuedReplyBehindTheEndpointOverride(t *testing.T) {
	service := singmux.NewService(echoDispatcher{})
	defer service.Close()
	client, err := singmux.NewClient(singmux.Options{Protocol: "smux", Dialer: servingSMUXDialer{service}, MaxConnections: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, _, original := rewrittenUDPContext(t)
	uplinkReader, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
	downlinkReader, downlinkWriter := pipe.New(pipe.WithoutSizeLimit())
	defer common.Interrupt(downlinkReader)
	reply := &endRecorder{Writer: downlinkWriter, written: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Handler{Ctx: context.Background(), Proxy: stubOutbound{}, smux: client}).Dispatch(ctx, &buf.Link{Reader: uplinkReader, Writer: reply})
	}()
	query := buf.FromBytes([]byte("query"))
	query.UDP = &original
	if err := uplinkWriter.WriteMultiBuffer(buf.MultiBuffer{query}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reply.written:
	case <-ctx.Done():
		t.Fatal("no reply reached the link")
	}
	common.Close(uplinkWriter)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("Dispatch did not return")
	}
	mb, err := downlinkReader.ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(mb)
	if err != nil || mb.String() != "query" {
		t.Fatalf("the queued reply after a clean end: %q, %v; want the echoed query", mb.String(), err)
	}
}
