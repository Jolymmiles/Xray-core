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
		q:    make(chan datagram, 2),
		done: make(chan struct{}),
	}
	c.q <- datagram{payload: bytes.Repeat([]byte{'x'}, 9000), from: peerAddr}
	c.q <- datagram{payload: []byte("next"), from: peerAddr}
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

// A conn that wrote to a second peer, as freedom's unconnected UDP does for a
// full-cone reply, reads that peer's datagrams with that peer's address, so
// the reply and a Firewall rule see the real source.
func TestConnReportsThePeerADatagramCameFrom(t *testing.T) {
	a := &allocation{done: make(chan struct{}), peers: map[string]*peer{}, byChan: map[uint16]*peer{}}
	first := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	second := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 3478}
	c := a.newConn(first)
	if _, err := c.attach(second); err != nil { // as WriteTo to second does
		t.Fatal(err)
	}
	a.deliver(second, []byte("from second"))
	a.deliver(first, []byte("from first"))
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, buf.Size)
	for _, want := range []struct {
		payload string
		from    *net.UDPAddr
	}{{"from second", second}, {"from first", first}} {
		n, addr, err := c.ReadFrom(p)
		if err != nil {
			t.Fatalf("ReadFrom: %v, want %q", err, want.payload)
		}
		if string(p[:n]) != want.payload || addr.String() != want.from.String() {
			t.Fatalf("ReadFrom = %q from %v, want %q from %v", p[:n], addr, want.payload, want.from)
		}
	}
}
