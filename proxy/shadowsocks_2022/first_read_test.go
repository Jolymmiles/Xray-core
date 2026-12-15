package shadowsocks_2022

import (
	"context"
	"fmt"
	"io"
	n "net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// firstReadInput returns mb with err from its timed read and reports a read
// after that.
type firstReadInput struct {
	mb    buf.MultiBuffer
	err   error
	again atomic.Bool
}

func (r *firstReadInput) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return r.mb, r.err
}

func (r *firstReadInput) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.again.Store(true)
	return nil, fmt.Errorf("read past first")
}

// A first read that ends the input sends what it returned and ends the
// request without another read; one that fails sends its data and returns
// the error; an empty remainder goes back to the pool (docs/FORK.md).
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
			want := "last"
			if tc == "empty" || tc == "empty-slice" {
				want = ""
			}
			first := buf.New()
			if _, err := first.WriteString(want); err != nil {
				t.Fatal(err)
			}
			defer first.Release()
			r := &firstReadInput{mb: buf.MultiBuffer{first}, err: io.EOF}
			if tc == "empty-slice" {
				r.mb = nil
			}
			if tc == "reset" {
				r.err = fmt.Errorf("reset on input")
			}
			tail := buf.New()
			defer tail.Release()
			if tc == "trailing" {
				r.mb = append(r.mb, tail)
			}
			done := make(chan error, 1)
			go func() { done <- client.Process(ctx, &buf.Link{Reader: r, Writer: buf.Discard}, connDialer{a}) }()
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
				if bad || string(h.EarlyData) != want || r.again.Load() || tc == "trailing" && tail.Cap() != 0 {
					t.Errorf("early=%q reread=%t tailCapacity=%d Process=%v", h.EarlyData, r.again.Load(), tail.Cap(), err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

// A first payload too long for the request header goes as body data: the
// header's length field would wrap (docs/FORK.md). Early data and body
// together hold the payload either way.
func TestClientSendsALongFirstPayload(t *testing.T) {
	for _, tc := range []string{"fit", "one-more"} {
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
			want := strings.Repeat("x", 65535-9)
			if tc == "one-more" {
				want += "x"
			}
			if tc == "empty" || tc == "empty-slice" {
				want = ""
			}
			first := buf.NewWithSize(int32(len(want)))
			if _, err := first.WriteString(want); err != nil {
				t.Fatal(err)
			}
			defer first.Release()
			r := &firstReadInput{mb: buf.MultiBuffer{first}, err: io.EOF}
			if tc == "empty-slice" {
				r.mb = nil
			}
			if tc == "reset" {
				r.err = fmt.Errorf("reset on input")
			}
			tail := buf.New()
			defer tail.Release()
			if tc == "trailing" {
				r.mb = append(r.mb, tail)
			}
			done := make(chan error, 1)
			go func() { done <- client.Process(ctx, &buf.Link{Reader: r, Writer: buf.Discard}, connDialer{a}) }()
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
				t.Logf("reply %v", err)
			}
			b.Close()
			select {
			case err := <-done:
				bad := err != nil
				if tc == "reset" {
					bad = err == nil || !strings.Contains(err.Error(), "reset on input")
				}
				if bad || got != want || r.again.Load() {
					t.Errorf("got %d bytes, want %d; reread=%t Process=%v", len(got), len(want), r.again.Load(), err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
