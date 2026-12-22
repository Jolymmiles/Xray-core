package singmux

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
)

// replyObserver signals the first reply the link accepted.
type replyObserver struct {
	buf.Writer
	written chan struct{}
}

func (w *replyObserver) WriteMultiBuffer(mb buf.MultiBuffer) error {
	err := w.Writer.WriteMultiBuffer(mb)
	if err == nil {
		select {
		case <-w.written:
		default:
			close(w.written)
		}
	}
	return err
}

func (w *replyObserver) Interrupt()   { common.Interrupt(w.Writer) }
func (w *replyObserver) Close() error { return common.Close(w.Writer) }

// A clean end closes the link's writer: a reply the link accepted before the
// upload ended reaches its reader, then the end of the link. Interrupting
// the writer dropped the reply, on UDP, on TCP and on TCP with half-close,
// over SMUX and over H2MUX, whose streams take the half-close path
// (docs/FORK.md).
func TestDispatchCleanEndKeepsTheAcceptedReplies(t *testing.T) {
	for _, test := range []struct {
		name, protocol, halfClose string
		tcp                       bool
	}{
		{"udp", "smux", "off", false},
		{"tcp", "smux", "off", true},
		{"tcp-half-close", "smux", "require", true},
		{"h2mux-udp", "h2mux", "off", false},
		{"h2mux-tcp", "h2mux", "off", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := NewService(&echoDispatcher{target: make(chan X.Destination, 1)})
			defer service.Close()
			client, err := NewClient(Options{Dialer: &serviceDialer{service: service}, Protocol: test.protocol, MaxConnections: 1, LogicalHalfClose: test.halfClose})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			link, peer := linkPair()
			defer common.Interrupt(peer.Reader)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			dest := X.UDPDestination(X.LocalHostIP, 53)
			if test.tcp {
				dest = X.TCPDestination(X.LocalHostIP, 53)
			}
			observer := &replyObserver{Writer: link.Writer, written: make(chan struct{})}
			link.Writer = observer
			result := make(chan error, 1)
			go func() { result <- client.Dispatch(ctx, link, dest) }()
			query := buf.FromBytes([]byte("query"))
			if !test.tcp {
				query.UDP = &dest
			}
			if err := peer.Writer.WriteMultiBuffer(buf.MultiBuffer{query}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-observer.written:
			case <-ctx.Done():
				t.Fatal("no reply reached the link")
			}
			common.Close(peer.Writer)
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("Dispatch() = %v, want a clean end", err)
				}
			case <-ctx.Done():
				t.Fatal("Dispatch did not return")
			}
			reader := peer.Reader.(buf.TimeoutReader)
			reply, err := reader.ReadMultiBufferTimeout(time.Second)
			got := reply.String()
			buf.ReleaseMulti(reply)
			if err != nil || got != "query" {
				t.Fatalf("the accepted reply after a clean end: %q, %v; want the echoed query", got, err)
			}
			tail, err := reader.ReadMultiBufferTimeout(time.Second)
			buf.ReleaseMulti(tail)
			if err != io.EOF {
				t.Fatalf("after the reply: %v, want the end of the link", err)
			}
		})
	}
}
