package singmux

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	X "github.com/xtls/xray-core/common/net"
)

// failingStreamDialer dials carriers that take the carrier request and fail
// every write after it, so each carrier works until its first stream opens.
type failingStreamDialer struct {
	dials atomic.Int32
	peers sync.WaitGroup
}

func (d *failingStreamDialer) DialContext(context.Context, X.Destination) (net.Conn, error) {
	d.dials.Add(1)
	clientConn, serverConn := net.Pipe()
	d.peers.Add(1)
	go func() {
		defer d.peers.Done()
		_, _ = io.Copy(io.Discard, serverConn)
	}()
	return &failAfterFirstWriteConn{Conn: clientConn, peer: serverConn}, nil
}

type failAfterFirstWriteConn struct {
	net.Conn
	peer   net.Conn
	writes atomic.Int32
}

var errCarrierWrite = errors.New("the carrier failed a write")

func (c *failAfterFirstWriteConn) Write(p []byte) (int, error) {
	if c.writes.Add(1) > 1 {
		return 0, errCarrierWrite
	}
	return c.Conn.Write(p)
}

func (c *failAfterFirstWriteConn) Close() error {
	_ = c.peer.Close()
	return c.Conn.Close()
}

// A server that takes carriers but on which no stream opens must not make the
// client dial carriers until the open's context ends: each dial is a TLS or
// REALITY handshake a censor sees. The open tries its first carrier and at
// most the client's recovery budget of others (SMB-13).
func TestClientBoundsTheCarriersOneOpenDials(t *testing.T) {
	dialer := &failingStreamDialer{}
	client, err := NewClient(Options{Dialer: dialer, Protocol: "smux"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		dialer.peers.Wait()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.openStream(ctx)
	if err == nil {
		_ = stream.Close()
		t.Fatal("a stream opened on a carrier that fails every write")
	}
	if ctx.Err() != nil {
		t.Fatalf("the open ran until its context ended (%v) and dialed %d carriers", err, dialer.dials.Load())
	}
	if dials, budget := int(dialer.dials.Load()), client.recoveryAttempts(); dials > 1+budget {
		t.Fatalf("one open dialed %d carriers, want its first and at most the recovery budget of %d others", dials, budget)
	}
}
