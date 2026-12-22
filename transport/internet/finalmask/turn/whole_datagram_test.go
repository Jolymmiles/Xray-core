package turn

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// The raw UDP paths of the fork, freedom and the UDP of the other outbounds,
// read buf.Size bytes and drop a datagram that does not fit instead of ending
// the session on it (docs/FORK.md). A conn drops a relayed datagram longer
// than the read the same way, and reads the next.
func TestConnDropsADatagramLongerThanTheRead(t *testing.T) {
	peerAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	c := &conn{
		a:    &allocation{done: make(chan struct{})},
		peer: &peer{addr: peerAddr},
		q:    make(chan []byte, 2),
		done: make(chan struct{}),
	}
	c.q <- bytes.Repeat([]byte{'x'}, 9000)
	c.q <- []byte("next")
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, buf.Size)
	n, addr, err := c.ReadFrom(p)
	if err != nil {
		t.Fatalf("ReadFrom: %v, want the datagram after the 9000-byte one", err)
	}
	if got := string(p[:n]); got != "next" || addr != peerAddr {
		t.Fatalf("ReadFrom = %q from %v, want %q from %v", got[:min(n, 8)], addr, "next", peerAddr)
	}
}
