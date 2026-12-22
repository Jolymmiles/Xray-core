package shadowsocks

import (
	"bytes"
	"context"
	"errors"
	"io"
	n "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

// failedFirstRead returns first with err from its timed read, as an input
// that a reset ended right after it delivered data.
type failedFirstRead struct {
	first *buf.Buffer
	err   error
}

func (r *failedFirstRead) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{r.first}, r.err
}

func (r *failedFirstRead) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, r.err }

// startFirstRead runs a request whose input is input over a recorded
// connection, and returns the connection, its peer and Process's result.
func startFirstRead(t *testing.T, ctx context.Context, input buf.Reader) (*recordingConn, n.Conn, <-chan error, *Validator) {
	t.Helper()
	dest := net.TCPDestination(net.LocalHostIP, 80)
	acc, err := (&Account{Password: "one", CipherType: CipherType_AES_128_GCM}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	user := &protocol.MemoryUser{Account: acc, Email: "test@example.org"}
	v := NewValidator(t.Context())
	if err := v.Add(user); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { acc.(*MemoryAccount).Cancel() })
	client := &Client{server: protocol.NewServerSpec(dest, user), policyManager: &policy.Instance{}}
	a, b := n.Pipe()
	t.Cleanup(func() {
		a.Close()
		b.Close()
	})
	for _, c := range []n.Conn{a, b} {
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	c := &recordingConn{Conn: a, data: make(chan []byte, 8)}
	client.parent = &proxyman.Handler{Transport: connDialer{c}}
	done := make(chan error, 1)
	go func() { done <- client.Process(ctx, &buf.Link{Reader: input, Writer: buf.Discard}) }()
	return c, b, done, v
}

// A request whose first read fails with an error other than EOF writes
// nothing, returns the error and releases the data read with it
// (docs/FORK.md), as upstream and sing-box send nothing for it: the client
// sent the header and that data first, so the server dialled the target for
// a request whose client was gone. interrupt is the realistic case: the
// inbound interrupts the uplink pipe when its client resets.
func TestClientWritesNothingWhenTheFirstReadFails(t *testing.T) {
	for _, mode := range []string{"reset", "interrupt"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}}), 4*time.Second)
			defer cancel()
			first := buf.New()
			if _, err := first.WriteString("last"); err != nil {
				t.Fatal(err)
			}
			var input buf.Reader = &failedFirstRead{first: first, err: errors.New("reset on input")}
			want := "reset on input"
			if mode == "interrupt" {
				first.Release()
				upR, upW := pipe.New()
				upW.Interrupt()
				input, want = upR, "closed pipe"
			}
			c, _, done, _ := startFirstRead(t, ctx, input)
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("Process() = %v, want the read error", err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if c.writes.Load() != 0 || first.Cap() != 0 {
				t.Fatalf("writes=%d, input buffer capacity %d; want no write and the buffer released", c.writes.Load(), first.Cap())
			}
		})
	}
}

// An input that ends before it sends anything gets the header alone and a
// half-close, as sing-box and Mihomo send (docs/FORK.md): the server's
// reply to a server-first protocol still comes back.
func TestClientSendsTheHeaderAloneWhenTheInputEndsEmpty(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, 80)
	ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 4*time.Second)
	defer cancel()
	upR, upW := pipe.New()
	upW.Close()
	c, peer, done, v := startFirstRead(t, ctx, upR)
	var wire []byte
	select {
	case wire = <-c.data:
	case err := <-done:
		t.Fatalf("Process() = %v before it wrote", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	h, body, err := ReadTCPSession(v, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	mb, err := body.ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	if h.Port != dest.Port || h.Address.String() != dest.Address.String() || !mb.IsEmpty() || err != io.EOF {
		t.Fatalf("target %v:%v and %d bytes after the header with %v, want the header alone", h.Address, h.Port, mb.Len(), err)
	}
	var reply bytes.Buffer
	out, err := WriteTCPResponse(h, &reply)
	if err != nil {
		t.Fatal(err)
	}
	if err := out.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("ok"))}); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(reply.Bytes()); err != nil {
		t.Fatal(err)
	}
	peer.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if c.writes.Load() != 1 || !c.half.Load() {
		t.Fatalf("writes=%d half=%v, want the header write and a half-close", c.writes.Load(), c.half.Load())
	}
}
