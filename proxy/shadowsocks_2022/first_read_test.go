package shadowsocks_2022

import (
	"context"
	"fmt"
	"io"
	n "net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// firstReadInput returns mb with err from its timed read, and err again from
// a read after that, as a pipe does.
type firstReadInput struct {
	mb  buf.MultiBuffer
	err error
}

func (r *firstReadInput) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return r.mb, r.err
}

func (r *firstReadInput) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, r.err }

type connDialer struct{ c stat.Connection }

func (d connDialer) Dial(context.Context, net.Destination) (stat.Connection, error) { return d.c, nil }
func (d connDialer) DestIpAddress() net.IP                                          { return nil }
func (d connDialer) SetOutboundGateway(context.Context, *session.Outbound)          {}

// A first read that ends the input sends what it returned and ends the
// request; one that fails sends the request header without the data that
// came with it, which goes back to the pool, and returns the error, as
// upstream's; an empty remainder goes back to the pool (docs/FORK.md).
func TestClientFirstReadEndsTheRequest(t *testing.T) {
	for _, tc := range []string{"normal", "empty", "empty-slice", "trailing", "reset"} {
		t.Run(tc, func(t *testing.T) {
			dest := net.TCPDestination(net.LocalHostIP, 80)
			ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 4*time.Second)
			defer cancel()
			m, err := GetCipherMethod(MethodAES128GCM)
			if err != nil {
				t.Fatal(err)
			}
			key := make([]byte, m.KeySaltLength)
			client := &Outbound{server: dest, method: m, pskList: [][]byte{key}, finalPSK: key, policyManager: &policy.Instance{}}
			a, b := n.Pipe()
			defer a.Close()
			defer b.Close()
			for _, c := range []n.Conn{a, b} {
				if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			payload := "last"
			if tc == "empty" || tc == "empty-slice" {
				payload = ""
			}
			want := payload
			if tc == "reset" {
				want = ""
			}
			first := buf.New()
			if _, err := first.WriteString(payload); err != nil {
				t.Fatal(err)
			}
			// first and tail belong to Process once it reads them; the test
			// releases only a buffer it never hands over.
			r := &firstReadInput{mb: buf.MultiBuffer{first}, err: io.EOF}
			if tc == "empty-slice" {
				r.mb = nil
				first.Release()
			}
			if tc == "reset" {
				r.err = fmt.Errorf("reset on input")
			}
			tail := buf.New()
			if tc == "trailing" {
				r.mb = append(r.mb, tail)
			} else {
				defer tail.Release()
			}
			done := make(chan error, 1)
			finished := make(chan struct{})
			go func() {
				client.parent = &proxyman.Handler{Transport: connDialer{a}}
				done <- client.Process(ctx, &buf.Link{Reader: r, Writer: buf.Discard})
				close(finished)
			}()
			// Also on a failed check, Process ends before the test returns:
			// it may still own the buffers it read.
			defer func() {
				a.Close()
				b.Close()
				<-finished
			}()
			salt := make([]byte, m.KeySaltLength)
			fixed := make([]byte, RequestHeaderFixedChunkLength+AEADTagSize)
			if _, err := io.ReadFull(b, salt); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(b, fixed); err != nil {
				t.Fatal(err)
			}
			aead, err := m.NewAEAD(DeriveSessionSubKey(key, salt, m.KeySaltLength))
			if err != nil {
				t.Fatal(err)
			}
			h, err := ReadClientRequestHeaderWithFixed(NewStreamReader(b, aead), fixed)
			if err != nil {
				t.Fatal(err)
			}
			reply := NewServerStreamWriter(b, m, key, salt)
			if err := reply.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("ok"))}); err != nil {
				t.Logf("reply %v", err)
			}
			b.Close()
			select {
			case err := <-done:
				bad := err != nil
				if tc == "reset" {
					bad = err == nil || !strings.Contains(err.Error(), "reset on input")
				}
				if bad || string(h.EarlyData) != want || tc == "trailing" && tail.Cap() != 0 || tc == "reset" && first.Cap() != 0 {
					t.Errorf("early=%q tailCapacity=%d firstCapacity=%d Process=%v", h.EarlyData, tail.Cap(), first.Cap(), err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

// A first buffer goes in the request header as early data up to what the
// header's 16-bit length leaves after the address and the padding length,
// and the rest follows as body data (docs/FORK.md), as sing-shadowsocks
// sends it: the whole buffer in the header wrapped that length past 65535
// bytes. Checked at that boundary with a domain target, whose address
// takes the most room; the payload arrives whole either way.
func TestClientSendsALongFirstPayload(t *testing.T) {
	domain := strings.Repeat("d", 200) + ".example"
	maxEarly := MaxPacketSize - (1 + 1 + len(domain) + 2) - 2
	for _, size := range []int{buf.Size, buf.Size + 1, maxEarly, maxEarly + 1, MaxPacketSize} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			dest := net.TCPDestination(net.DomainAddress(domain), 80)
			ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 4*time.Second)
			defer cancel()
			m, err := GetCipherMethod(MethodAES128GCM)
			if err != nil {
				t.Fatal(err)
			}
			key := make([]byte, m.KeySaltLength)
			client := &Outbound{server: dest, method: m, pskList: [][]byte{key}, finalPSK: key, policyManager: &policy.Instance{}}
			a, b := n.Pipe()
			defer a.Close()
			defer b.Close()
			for _, c := range []n.Conn{a, b} {
				if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			want := strings.Repeat("x", size)
			first := buf.NewWithSize(int32(len(want)))
			if _, err := first.WriteString(want); err != nil {
				t.Fatal(err)
			}
			// first belongs to Process once it reads it.
			r := &firstReadInput{mb: buf.MultiBuffer{first}, err: io.EOF}
			done := make(chan error, 1)
			finished := make(chan struct{})
			go func() {
				client.parent = &proxyman.Handler{Transport: connDialer{a}}
				done <- client.Process(ctx, &buf.Link{Reader: r, Writer: buf.Discard})
				close(finished)
			}()
			// Also on a failed check, Process ends before the test returns:
			// it may still own the buffers it read.
			defer func() {
				a.Close()
				b.Close()
				<-finished
			}()
			salt := make([]byte, m.KeySaltLength)
			fixed := make([]byte, RequestHeaderFixedChunkLength+AEADTagSize)
			if _, err := io.ReadFull(b, salt); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(b, fixed); err != nil {
				t.Fatal(err)
			}
			aead, err := m.NewAEAD(DeriveSessionSubKey(key, salt, m.KeySaltLength))
			if err != nil {
				t.Fatal(err)
			}
			stream := NewStreamReader(b, aead)
			h, err := ReadClientRequestHeaderWithFixed(stream, fixed)
			if err != nil {
				t.Fatal(err)
			}
			wantEarly := min(size, maxEarly)
			if len(h.EarlyData) != wantEarly {
				t.Fatalf("the header carries %d bytes of early data, want %d", len(h.EarlyData), wantEarly)
			}
			got := string(h.EarlyData)
			for len(got) < len(want) {
				mb, err := stream.ReadMultiBuffer()
				got += mb.String()
				buf.ReleaseMulti(mb)
				if err != nil {
					t.Fatalf("after %d of %d bytes: %v", len(got), len(want), err)
				}
			}
			reply := NewServerStreamWriter(b, m, key, salt)
			if err := reply.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("ok"))}); err != nil {
				t.Fatal(err)
			}
			b.Close()
			select {
			case err := <-done:
				if err != nil || got != want {
					t.Errorf("got %d bytes, want %d; Process=%v", len(got), len(want), err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
