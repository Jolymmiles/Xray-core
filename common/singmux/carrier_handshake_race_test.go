package singmux

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	X "github.com/xtls/xray-core/common/net"
)

// lateWriteConn completes a write only once the connection is closed, as a
// carrier write does that ends together with the handshake deadline.
type lateWriteConn struct {
	net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *lateWriteConn) Write(payload []byte) (int, error) {
	<-c.closed
	return len(payload), nil
}

func (c *lateWriteConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type connDialer struct{ connection net.Conn }

func (d connDialer) DialContext(context.Context, X.Destination) (net.Conn, error) {
	return d.connection, nil
}

// The handshake deadline can close the carrier while the last step of the
// handshake succeeds. The client then reports the timeout and leaves no
// session: it used to put the closed carrier into its pool.
func TestClientCarrierHandshakeDeadlineDuringTheLastStep(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	client := &Client{
		dialer:                  connDialer{connection: &lateWriteConn{Conn: local, closed: make(chan struct{})}},
		protocol:                "smux",
		logicalHalfClose:        "off",
		carrierHandshakeTimeout: 50 * time.Millisecond,
	}
	session, err := client.createSession(t.Context())
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("createSession = %v, want os.ErrDeadlineExceeded", err)
	}
	if session != nil {
		t.Errorf("createSession returned a session (closed: %v) past its deadline", session.IsClosed())
		_ = session.Close()
	}
}
