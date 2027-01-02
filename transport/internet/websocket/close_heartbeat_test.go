package websocket

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/websocket"
)

// heldPingConn holds a ping write until the socket closes, as a peer that
// stopped reading holds it once the send buffers fill.
type heldPingConn struct {
	net.Conn
	once            sync.Once
	writing, closed chan struct{}
}

func (c *heldPingConn) Write(b []byte) (int, error) {
	if len(b) > 0 && b[0] == 0x89 {
		close(c.writing)
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *heldPingConn) Close() error {
	var err error
	c.once.Do(func() { close(c.closed); err = c.Conn.Close() })
	return err
}

// Close must reach the socket while a heartbeat ping is held in its write:
// the fork's task.Periodic joins its callback on Close, and only closing the
// socket ends that write (docs/FORK.md). Before the fix Close waited until
// something else closed the socket.
func TestCloseDoesNotWaitForAHeldHeartbeat(t *testing.T) {
	upgraded := make(chan *websocket.Conn, 1)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Upgrade(w, r, "")
		if err != nil {
			t.Error(err)
			return
		}
		upgraded <- conn
	}))
	defer s.Close()
	raw, err := net.Dial("tcp", s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	held := &heldPingConn{Conn: raw, writing: make(chan struct{}), closed: make(chan struct{})}
	defer held.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cl, err := websocket.Client(ctx, held, "/", http.Header{"Host": {"localhost"}})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case peer := <-upgraded:
		defer peer.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("no peer")
	}
	conn := NewConnection(cl, cl.RemoteAddr(), nil, 1)
	select {
	case <-held.writing:
	case <-time.After(4 * time.Second):
		t.Fatal("no ping")
	}
	done := make(chan error, 1)
	go func() { done <- conn.Close() }()
	select {
	case err := <-done:
		t.Logf("Close returned %v", err)
	case <-time.After(10 * time.Second):
		t.Error("Close outlived the 5 s close-frame deadline; the socket is still open")
		if err := held.Close(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-done:
			t.Logf("after external close: %v", err)
		case <-time.After(time.Second):
			t.Fatal("Close still blocked")
		}
	}
}
