package trojan

import (
	"bytes"
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// lastPayloadReader returns its only payload with EOF from the timed first
// read.
type lastPayloadReader struct{}

func (lastPayloadReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{buf.FromBytes([]byte("last"))}, io.EOF
}
func (lastPayloadReader) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }

type pipeDialer struct{ conn stat.Connection }

func (d pipeDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	return d.conn, nil
}
func (pipeDialer) DestIpAddress() net.IP                                 { return nil }
func (pipeDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

// A request whose first read returns its last payload with EOF sends the
// header and that payload and ends normally (docs/FORK.md). The client
// returned the EOF as an error before it flushed either.
func TestClientSendsAFirstPayloadReadWithEOF(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, 80)
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}})
	c := &Client{server: protocol.NewServerSpec(dest, &protocol.MemoryUser{Account: &MemoryAccount{Key: hexSha224("test")}}), policyManager: &policy.Instance{}}
	a, b := stdnet.Pipe()
	defer a.Close()
	defer b.Close()
	for _, conn := range []stdnet.Conn{a, b} {
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- c.Process(ctx, &buf.Link{Reader: lastPayloadReader{}, Writer: buf.Discard}, pipeDialer{a})
	}()
	got, err := io.ReadAll(b)
	if err != nil && !bytes.HasSuffix(got, []byte("last")) {
		t.Error(err)
	}
	b.Close()
	select {
	case e := <-done:
		if !bytes.HasSuffix(got, []byte("last")) {
			t.Fatalf("got %d bytes, missing terminal payload, process error = %v", len(got), e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no completion")
	}
}
