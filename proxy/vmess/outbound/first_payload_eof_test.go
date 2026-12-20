package outbound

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
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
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

// A request whose first read returns its last payload with EOF sends that
// payload and the termination signal and ends without another read; a
// first write that fails, even with an error wrapping EOF, fails the
// request (docs/FORK.md). The client returned the EOF as an error before
// flushing.
func TestClientEndsWithAFirstPayloadReadWithEOF(t *testing.T) {
	// reset: the first read returns the payload with another error; the
	// request and payload still go out before the request ends with it.
	for _, mode := range []string{"last", "termination", "writeEOF", "reset"} {
		t.Run(mode, func(t *testing.T) {
			dest := net.TCPDestination(net.LocalHostIP, 80)
			ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 4*time.Second)
			defer cancel()

			acc, err := (&vmess.Account{Id: "11223344-5566-7788-9900-112233445566", SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_AES128_GCM}}).AsAccount()
			if err != nil {
				t.Fatal(err)
			}
			acc.(*vmess.MemoryAccount).NoTerminationSignal = mode != "termination"
			user := &protocol.MemoryUser{Account: acc, Email: "test@example.org"}
			v := vmess.NewTimedUserValidator(context.Background())
			if err := v.Add(user); err != nil {
				t.Fatal(err)
			}
			defer acc.(*vmess.MemoryAccount).Cancel()
			client := &Handler{server: protocol.NewServerSpec(dest, user), policyManager: &policy.Instance{}}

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
				r.n = 4 * buf.Size // more than the buffered writer holds: it writes during the first copy
			}
			done := make(chan error, 1)
			client.parent = &proxyman.Handler{Transport: connDialer{c}}
			go func() { done <- client.Process(ctx, &buf.Link{Reader: r, Writer: buf.Discard}) }()
			if c.fail {
				// The peer stays open: the request fails on its own write.
				defer b.Close()
				select {
				case err := <-done:
					// The upload's own failure, not the download's end when
					// the peer closes.
					if err == nil || !strings.Contains(err.Error(), "payload") {
						t.Errorf("Process() = %v, want the rejected payload write; writes=%d, half-close=%v", err, c.writes.Load(), c.half.Load())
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

			hist := encoding.NewSessionHistory()
			defer hist.Close()
			ss := encoding.NewServerSession(v, hist)
			h, err := ss.DecodeRequestHeader(&wire, false)
			if err != nil {
				t.Fatal(err)
			}
			body, err := ss.DecodeRequestBody(h, &wire)
			if err != nil {
				t.Fatal(err)
			}

			if h.Port != dest.Port || h.Address.String() != dest.Address.String() {
				t.Fatal(h)
			}
			mb, err := body.ReadMultiBuffer()
			if err != nil && err != io.EOF {
				t.Fatal(err)
			}
			defer buf.ReleaseMulti(mb)
			if mb.String() != "last" {
				t.Fatalf("payload=%q", mb.String())
			}

			if mode == "termination" {
				last, err := body.ReadMultiBuffer()
				buf.ReleaseMulti(last)
				if err != io.EOF {
					t.Fatalf("termination=%v", err)
				}
			}
			ss.EncodeResponseHeader(&protocol.ResponseHeader{}, &reply)
			out, err := ss.EncodeResponseBody(h, &reply)
			if err != nil {
				t.Fatal(err)
			}
			if err := out.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("ok"))}); err != nil {
				t.Fatal(err)
			}
			if err := out.WriteMultiBuffer(buf.MultiBuffer{}); err != nil {
				t.Fatal(err)
			}

			// After a reset the client has ended its request with the
			// error and closed the connection; there is no one to reply to.
			if reply.Len() != 0 && mode != "reset" {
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
			if r.again.Load() || c.writes.Load() != want || c.half.Load() != false {
				t.Fatalf("reread=%v writes=%d want=%d half=%v", r.again.Load(), c.writes.Load(), want, c.half.Load())
			}
		})
	}
}
