package trojan

import (
	"bytes"
	"context"
	"fmt"
	"io"
	n "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// lastInput returns its last payload with EOF from the timed first read, and
// EOF again from a read after that, as a pipe or a connection does.
type lastInput struct{ n int }

func (r *lastInput) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	if r.n != 0 {
		return buf.MultiBuffer{buf.FromBytes(bytes.Repeat([]byte("x"), r.n))}, nil
	}
	return buf.MultiBuffer{buf.FromBytes([]byte("last"))}, io.EOF
}

func (r *lastInput) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }

type connDialer struct{ c stat.Connection }

func (d connDialer) Dial(context.Context, net.Destination) (stat.Connection, error) { return d.c, nil }
func (d connDialer) DestIpAddress() net.IP                                          { return nil }
func (d connDialer) SetOutboundGateway(context.Context, *session.Outbound)          {}

type recordingConn struct {
	n.Conn
	fail   bool
	writes atomic.Int32
	half   atomic.Bool
	data   chan []byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	if c.fail {
		return 0, fmt.Errorf("send failed: %w", io.EOF)
	}
	select {
	case c.data <- bytes.Clone(p):
		return len(p), nil
	default:
		return 0, fmt.Errorf("too many writes")
	}
}
func (c *recordingConn) CloseWrite() error { c.half.Store(true); return nil }

// A request whose first read returns its last payload with EOF sends the
// header and that payload in one write, half-closes and ends; a first write
// that fails, even with an error wrapping EOF, fails the request
// (docs/FORK.md). The client returned the EOF as an error before flushing,
// and then took a failed write for the end of input.
func TestClientEndsWithAFirstPayloadReadWithEOF(t *testing.T) {
	for _, mode := range []string{"last", "writeEOF"} {
		t.Run(mode, func(t *testing.T) {
			dest := net.TCPDestination(net.LocalHostIP, 80)
			ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 4*time.Second)
			defer cancel()

			user := &protocol.MemoryUser{Account: &MemoryAccount{Key: hexSha224("test")}}
			client := &Client{server: protocol.NewServerSpec(dest, user), policyManager: &policy.Instance{}}

			a, b := n.Pipe()
			defer a.Close()
			defer b.Close()
			for _, c := range []n.Conn{a, b} {
				if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			c := &recordingConn{Conn: a, data: make(chan []byte, 8), fail: mode == "writeEOF"}
			r := &lastInput{}
			if c.fail {
				r.n = buf.Size
			}
			done := make(chan error, 1)
			client.parent = &proxyman.Handler{Transport: connDialer{c}}
			go func() { done <- client.Process(ctx, &buf.Link{Reader: r, Writer: buf.Discard}) }()
			if c.fail {
				b.Close()
				select {
				case err := <-done:
					if err == nil {
						t.Errorf("Process succeeded despite rejected write, writes=%d, half-close=%v", c.writes.Load(), c.half.Load())
					} else {
						t.Logf("rejected write returned %v", err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				return
			}
			var wire bytes.Buffer
			select {
			case p := <-c.data:
				wire.Write(p)
				t.Logf("write %d bytes", len(p))
			case err := <-done:
				t.Fatalf("process exited before its write: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}

			header := &ConnReader{Reader: &wire}
			if err := header.ParseHeader(); err != nil {
				t.Fatal(err)
			}
			if header.Target != dest || wire.String() != "last" {
				t.Fatalf("target=%v payload=%q", header.Target, wire.String())
			}
			b.Close()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if c.writes.Load() != 1 || !c.half.Load() {
				t.Fatalf("writes=%d half=%v, want one write and a half-close", c.writes.Load(), c.half.Load())
			}
		})
	}
}
