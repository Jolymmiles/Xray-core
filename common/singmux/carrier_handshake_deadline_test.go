package singmux

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// linkCarrier builds a carrier the way Xray builds one around a link
// (app/proxyman/inbound/smux_dispatcher.go, outbound/singmux_dialer.go): a
// cnc.Connection, whose SetDeadline does nothing. peer reads what the carrier
// writes and writes what it reads.
func linkCarrier(t *testing.T) (net.Conn, *transport.Link) {
	t.Helper()
	inboundReader, inboundWriter := pipe.New(pipe.WithoutSizeLimit())
	outboundReader, outboundWriter := pipe.New(pipe.WithoutSizeLimit())
	carrier := cnc.NewConnection(
		cnc.ConnectionInputMulti(outboundWriter),
		cnc.ConnectionOutputMulti(inboundReader),
	)
	t.Cleanup(func() {
		common.Interrupt(inboundWriter)
		common.Interrupt(outboundReader)
		_ = carrier.Close()
	})
	return carrier, &transport.Link{Reader: outboundReader, Writer: inboundWriter}
}

func isHandshakeTimeout(err error) bool {
	var timeout net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout()
}

// A link carrier that sends nothing after it was authenticated ends at the
// carrier handshake deadline (SMB-1). The deadline was set with SetDeadline,
// which a cnc.Connection ignores, so such a carrier stayed open for good.
func TestServiceCarrierHandshakeDeadlineOnALinkCarrier(t *testing.T) {
	service := NewService(&echoDispatcher{target: make(chan X.Destination, 1)})
	defer service.Close()
	service.carrierHandshakeTimeout = 50 * time.Millisecond
	carrier, _ := linkCarrier(t)
	result := make(chan error, 1)
	go func() { result <- service.NewConnection(context.Background(), carrier) }()
	select {
	case err := <-result:
		if !isHandshakeTimeout(err) {
			t.Fatalf("NewConnection = %v, want a handshake timeout", err)
		}
	case <-time.After(2 * time.Second):
		_ = carrier.Close()
		<-result
		t.Fatal("a silent link carrier outlived its 50 ms handshake deadline by 2 s")
	}
}

// silentCarrierDialer hands out link carriers whose server reads the
// carrier request and never answers.
type silentCarrierDialer struct {
	t     *testing.T
	mu    sync.Mutex
	dials int
}

func (d *silentCarrierDialer) DialContext(context.Context, X.Destination) (net.Conn, error) {
	d.mu.Lock()
	d.dials++
	d.mu.Unlock()
	carrier, server := linkCarrier(d.t)
	go func() {
		for {
			mb, err := server.Reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if err != nil {
				return
			}
		}
	}()
	return carrier, nil
}

// A client that negotiates its carrier gives up at the carrier handshake
// deadline when the server never answers (SMB-1): the read of the answer
// had only SetDeadline, which a link carrier ignores, and waited for the
// request's context.
func TestClientCarrierHandshakeDeadlineOnALinkCarrier(t *testing.T) {
	dialer := &silentCarrierDialer{t: t}
	client, err := NewClient(Options{Dialer: dialer, Protocol: "smux", MaxConnections: 1, LogicalHalfClose: "require"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.carrierHandshakeTimeout = 50 * time.Millisecond
	link, peer := linkPair()
	defer common.Interrupt(peer.Reader)
	defer common.Interrupt(peer.Writer)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- client.Dispatch(ctx, link, X.TCPDestination(X.LocalHostIP, 80)) }()
	select {
	case err := <-result:
		if !isHandshakeTimeout(err) {
			t.Fatalf("Dispatch = %v, want a carrier handshake timeout", err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		<-result
		t.Fatal("the client waited past its 50 ms carrier handshake deadline for 2 s")
	}
}
