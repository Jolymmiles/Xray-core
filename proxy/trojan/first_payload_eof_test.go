package trojan

import (
	"bytes"
	"context"
	"fmt"
	"io"
	n "net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type lastInput struct {
	n     int
	err   error // instead of io.EOF
	again atomic.Bool
}

func (r *lastInput) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	if r.n != 0 {
		return buf.MultiBuffer{buf.FromBytes(bytes.Repeat([]byte("x"), r.n))}, nil
	}
	if r.err != nil {
		return buf.MultiBuffer{buf.FromBytes([]byte("last"))}, r.err
	}
	return buf.MultiBuffer{buf.FromBytes([]byte("last"))}, io.EOF
}

func (r *lastInput) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.again.Store(true)
	return nil, fmt.Errorf("read past first")
}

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
// header and that payload in one write, half-closes and ends without
// another read; a first write that fails, even with an error wrapping EOF,
// fails the request (docs/FORK.md). The client returned the EOF as an error
// before flushing, and then took a failed write for the end of input.
func TestClientEndsWithAFirstPayloadReadWithEOF(t *testing.T) {
	// reset: the first read returns the payload with another error, which
	// the request ends with once the header and payload went out.
	for _, mode := range []string{"last", "writeEOF", "reset"} {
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
			if mode == "reset" {
				r.err = errors.New("reset on input")
			}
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
			var wire, reply bytes.Buffer
			want := int32(1)
			if mode == "termination" {
				want = 2
			}
			for range want {
				select {
				case p := <-c.data:
					wire.Write(p)
					t.Logf("write %d bytes", len(p))
				case err := <-done:
					if mode != "reset" {
						t.Fatalf("process exited before expected writes: %v", err)
					}
					// A reset request ends right after its flush: the
					// write may already be queued. Keep the result for the
					// check below and take the write.
					done <- err
					select {
					case p := <-c.data:
						wire.Write(p)
					case <-ctx.Done():
						t.Fatalf("the reset request ended with %v and wrote nothing", err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}

			header := &ConnReader{Reader: &wire}
			if err := header.ParseHeader(); err != nil {
				t.Fatal(err)
			}
			if header.Target != dest || wire.String() != "last" {
				t.Fatalf("target=%v payload=%q", header.Target, wire.String())
			}

			if reply.Len() != 0 {
				if _, err := b.Write(reply.Bytes()); err != nil {
					t.Fatal(err)
				}
			}
			b.Close()
			select {
			case err := <-done:
				if mode == "reset" {
					if err == nil || !strings.Contains(err.Error(), "reset on input") {
						t.Errorf("Process() = %v, want the read error", err)
					}
					if r.again.Load() || c.writes.Load() != want {
						t.Fatalf("reread=%v writes=%d want=%d", r.again.Load(), c.writes.Load(), want)
					}
					return
				}
				if err != nil {
					t.Error(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if r.again.Load() || c.writes.Load() != want || c.half.Load() != true {
				t.Fatalf("reread=%v writes=%d want=%d half=%v", r.again.Load(), c.writes.Load(), want, c.half.Load())
			}
		})
	}
}
