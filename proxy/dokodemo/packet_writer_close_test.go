package dokodemo_test

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/dokodemo"
)

// blockingSocket's WriteTo waits until the socket is closed, as a reply
// write does that the link's end interrupts.
type blockingSocket struct {
	net.PacketConn
	writing chan struct{}
	closed  chan struct{}
	once    sync.Once
	closes  atomic.Int32
}

func (s *blockingSocket) WriteTo([]byte, net.Addr) (int, error) {
	close(s.writing)
	<-s.closed
	return 0, net.ErrClosed
}

func (s *blockingSocket) Close() error {
	s.closes.Add(1)
	s.once.Do(func() { close(s.closed) })
	return nil
}

// Close may run while a reply write is in flight: the SMUX client ends the
// link when one copy is done, and the other may still write (docs/FORK.md).
// The socket map is not read and written at once (run with -race), each
// socket is closed once, and a write after Close ends with an error.
func TestPacketWriterClosesWhileAReplyIsWritten(t *testing.T) {
	socket := &blockingSocket{writing: make(chan struct{}), closed: make(chan struct{})}
	source := xnet.UDPDestination(xnet.IPAddress([]byte{127, 0, 0, 2}), 53)
	writer := dokodemo.NewPacketWriter(socket, &source, 0, &net.UDPAddr{})
	written := make(chan error, 1)
	go func() {
		reply := buf.New()
		reply.WriteString("reply")
		reply.UDP = &source
		written <- writer.WriteMultiBuffer(buf.MultiBuffer{reply})
	}()
	<-socket.writing
	closed := make(chan struct{})
	go func() {
		writer.(interface{ Close() error }).Close()
		close(closed)
	}()
	select {
	case <-written:
	case <-time.After(5 * time.Second):
		t.Fatal("the reply write did not end on Close")
	}
	<-closed
	if n := socket.closes.Load(); n != 1 {
		t.Fatalf("the socket was closed %d times, want once", n)
	}
	reply := buf.New()
	reply.WriteString("late")
	reply.UDP = &source
	if err := writer.WriteMultiBuffer(buf.MultiBuffer{reply}); err == nil {
		t.Fatal("a write after Close succeeded, want an error")
	}
}
