package http

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	n "net"
	stdhttp "net/http"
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

// A tunnel request whose first read returns its last payload with EOF sends
// that payload with the request header and ends without another read
// (docs/FORK.md).
func TestClientEndsWithAFirstPayloadReadWithEOF(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, 80)
	ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 4*time.Second)
	defer cancel()
	client := &Client{server: protocol.NewServerSpec(dest, nil), policyManager: &policy.Instance{}}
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
	br := bufio.NewReader(b)
	req, err := stdhttp.ReadRequest(br)
	if err != nil {
		t.Fatal(err)
	}
	req.Body.Close()
	if _, err := io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	var payload [4]byte
	if _, err := io.ReadFull(br, payload[:]); err != nil {
		t.Fatal(err)
	}
	// The peer ends the tunnel, so the download ends on its own.
	b.Close()
	select {
	case err := <-done:
		if string(payload[:]) != "last" || r.again.Load() || err != nil {
			t.Errorf("payload=%q reread=%v result=%v", payload, r.again.Load(), err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
