package noise

import (
	"net"
	"testing"
	"time"
)

// heldPacketConn holds the writes to one address until release is closed.
type heldPacketConn struct {
	fakePacketConn
	held    string
	writing chan struct{}
	release chan struct{}
}

func (c *heldPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr.String() == c.held {
		c.writing <- struct{}{}
		<-c.release
	}
	return c.fakePacketConn.WriteTo(p, addr)
}

// One lock was held for all peers while the noise for one of them went out,
// its delays included. A server sent nobody anything for that long, and a
// Hysteria listener that says goodbye to its idle clients took the delays of
// all of them one after the other.
func TestNoiseForOnePeerDoesNotHoldTheOthers(t *testing.T) {
	first, second := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 2}
	raw := &heldPacketConn{held: first.String(), writing: make(chan struct{}, 8), release: make(chan struct{})}
	conn, err := NewConnServer(&Config{Items: []*Item{{Packet: []byte("noise")}}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	write := func(addr net.Addr) chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, err := conn.WriteTo([]byte("data"), addr); err != nil {
				t.Error(err)
			}
		}()
		return done
	}
	held := write(first)
	<-raw.writing
	select {
	case <-write(second):
	case <-time.After(5 * time.Second):
		t.Error("a peer waits for the noise of another one")
	}
	close(raw.release)
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the write to the first peer does not end")
	}
}
