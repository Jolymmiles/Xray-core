package outbound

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
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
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
func startFirstRead(t *testing.T, ctx context.Context, input buf.Reader) (*recordingConn, n.Conn, <-chan error, *vmess.TimedUserValidator) {
	t.Helper()
	dest := net.TCPDestination(net.LocalHostIP, 80)
	acc, err := (&vmess.Account{Id: "11223344-5566-7788-9900-112233445566", SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_AES128_GCM}}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	user := &protocol.MemoryUser{Account: acc, Email: "test@example.org"}
	v := vmess.NewTimedUserValidator(context.Background())
	if err := v.Add(user); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { acc.(*vmess.MemoryAccount).Cancel() })
	client := &Handler{server: protocol.NewServerSpec(dest, user), policyManager: &policy.Instance{}}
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

// An input that ends before it sends anything gets the header alone and
// then the termination signal, as sing-box sends the header alone on such an
// end (docs/FORK.md): the server's reply to a server-first protocol still
// comes back.
func TestClientSendsTheHeaderAloneWhenTheInputEndsEmpty(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, 80)
	ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 4*time.Second)
	defer cancel()
	upR, upW := pipe.New()
	upW.Close()
	c, peer, done, v := startFirstRead(t, ctx, upR)
	var wire bytes.Buffer
	var sizes []int
	for range 2 {
		select {
		case p := <-c.data:
			wire.Write(p)
			sizes = append(sizes, len(p))
		case err := <-done:
			t.Fatalf("Process() = %v after writes of %v bytes, want the header and the termination signal", err, sizes)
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
	mb, err := body.ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	if h.Port != dest.Port || h.Address.String() != dest.Address.String() || !mb.IsEmpty() || err != io.EOF || wire.Len() != 0 {
		t.Fatalf("target %v:%v, %d payload bytes with %v and %d bytes left, want the header alone and the termination signal", h.Address, h.Port, mb.Len(), err, wire.Len())
	}
	var reply bytes.Buffer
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
	if c.writes.Load() != 2 {
		t.Fatalf("writes=%d, want the header and the termination signal", c.writes.Load())
	}
}

// lateInput has nothing at its first, timed read, which returns an empty
// batch without an error, as a reader does whose connection returned no bytes
// or whose datagram was empty, and then its payload.
type lateInput struct{ empty, late *buf.Buffer }

func (r *lateInput) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{r.empty}, nil
}

func (r *lateInput) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.late == nil {
		return nil, io.EOF
	}
	mb := buf.MultiBuffer{r.late}
	r.late = nil
	return mb, nil
}

// A first read that returns nothing and no error is no end of the input: the
// header goes alone and the request goes on (docs/FORK.md). The empty batch
// went out as the chunk that ends the request, and the server dropped the
// rest.
func TestClientSendsWhatFollowsAnEmptyFirstRead(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, 80)
	ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 4*time.Second)
	defer cancel()
	empty := buf.New()
	defer empty.Release()
	c, _, done, v := startFirstRead(t, ctx, &lateInput{empty: empty, late: buf.FromBytes([]byte("late"))})
	var wire bytes.Buffer
	for range 2 { // the header, then the payload
		select {
		case p := <-c.data:
			wire.Write(p)
		case err := <-done:
			t.Fatalf("Process() = %v after %d writes", err, c.writes.Load())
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
	mb, err := body.ReadMultiBuffer()
	defer buf.ReleaseMulti(mb)
	if mb.String() != "late" {
		t.Fatalf("the server read %q, %v, want %q", mb.String(), err, "late")
	}
	if empty.Cap() != 0 {
		t.Fatalf("the empty batch kept a buffer of capacity %d", empty.Cap())
	}
}
