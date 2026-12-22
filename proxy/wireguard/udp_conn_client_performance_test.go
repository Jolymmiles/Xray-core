package wireguard

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// replyingPacketConn returns its replies in turn, one per ReadFrom, and like
// a UDP socket cuts one longer than the buffer it reads into.
type replyingPacketConn struct {
	net.PacketConn
	replies [][]byte
	next    int
	peer    *net.UDPAddr
}

func (c *replyingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n := copy(p, c.replies[c.next])
	c.next = (c.next + 1) % len(c.replies)
	return n, c.peer, nil
}

// BenchmarkUDPConnClientRead measures the WireGuard and MASQUE outbounds'
// UDP read path returning one reply of the tunnel. It reads into a scratch of
// buf.Size+1 bytes and copies the reply into a Buffer, where main read into
// the Buffer. 64 and 1200 bytes are a DNS and a QUIC reply and 8192 bytes fill
// a Buffer. In "9000+1200" the client drops the 9000-byte reply, which main
// returns cut to buf.Size, before it returns the next one: that case has no
// main side. One op is one reply returned and released.
func BenchmarkUDPConnClientRead(b *testing.B) {
	peer := &net.UDPAddr{IP: net.IP{192, 0, 2, 7}, Port: 5353}
	for _, c := range []struct {
		name  string
		sizes []int
	}{
		{"64", []int{64}},
		{"1200", []int{1200}},
		{"8192", []int{buf.Size}},
		{"9000+1200", []int{9000, 1200}},
	} {
		replies := make([][]byte, len(c.sizes))
		for i, size := range c.sizes {
			replies[i] = bytes.Repeat([]byte{1}, size)
		}
		returned := int32(c.sizes[len(c.sizes)-1])
		b.Run(c.name, func(b *testing.B) {
			client := &UDPConnClient{PacketConn: &replyingPacketConn{replies: replies, peer: peer}, Dest: peer}
			b.SetBytes(int64(returned))
			b.ReportAllocs()
			for b.Loop() {
				mb, err := client.ReadMultiBuffer()
				if err != nil || mb.Len() != returned {
					b.Fatalf("read %d bytes, want %d: %v", mb.Len(), returned, err)
				}
				buf.ReleaseMulti(mb)
			}
		})
	}
}
