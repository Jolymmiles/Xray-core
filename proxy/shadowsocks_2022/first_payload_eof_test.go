package shadowsocks_2022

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
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type lastInput struct {
	n     int
	again atomic.Bool
}

func (r *lastInput) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	if r.n != 0 {
		return buf.MultiBuffer{buf.FromBytes(bytes.Repeat([]byte("x"), r.n))}, nil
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

// A request whose first read returns its last payload with EOF sends that
// payload and ends without another read (docs/FORK.md); the client dropped
// the payload and read again.
func TestClientEndsWithAFirstPayloadReadWithEOF(t *testing.T) {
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
	if err := b.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	r := new(lastInput)
	done := make(chan error, 1)
	client.parent = &proxyman.Handler{Transport: connDialer{a}}
	go func() { done <- client.Process(ctx, &buf.Link{Reader: r, Writer: buf.Discard}) }()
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
	// The server answers and ends the connection, so the download ends on
	// its own.
	reply := NewServerStreamWriter(b, m, key, salt)
	if err := reply.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("ok"))}); err != nil {
		t.Fatal(err)
	}
	b.Close()
	select {
	case err := <-done:
		if string(h.EarlyData) != "last" || r.again.Load() || err != nil {
			t.Errorf("decoded payload=%q reread=%v result=%v", h.EarlyData, r.again.Load(), err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
