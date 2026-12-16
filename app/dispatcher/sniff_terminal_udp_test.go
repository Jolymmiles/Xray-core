package dispatcher

import (
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	dns "github.com/xtls/xray-core/common/protocol/dns"
)

// endingUDPSource returns its datagram batch with EOF, or on its own and
// then EOF when separate.
type endingUDPSource struct {
	batch    buf.MultiBuffer
	separate bool
}

func (r *endingUDPSource) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return r.ReadMultiBuffer()
}

func (r *endingUDPSource) ReadMultiBuffer() (buf.MultiBuffer, error) {
	m := r.batch
	r.batch = nil
	if r.separate && m != nil {
		return m, nil
	}
	return m, io.EOF
}

// A UDP datagram that sniffing cached before the input ended reaches the
// DNS proxy's reader and the endpoint override like any other datagram
// (docs/FORK.md): returned with the error, both dropped it, and the DNS
// reader also kept its buffer.
func TestSniffCacheHandsOverADatagramBeforeTheEnd(t *testing.T) {
	for _, which := range []string{"DNS", "override"} {
		for _, input := range []string{"together", "separate"} {
			t.Run(which+"_"+input, func(t *testing.T) {
				b := buf.New()
				defer b.Release()
				original := net.UDPDestination(net.DomainAddress("dns.example"), 53)
				replacement := net.IPAddress([]byte{192, 0, 2, 7})
				b.UDP = &original
				if _, err := b.Write([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01")); err != nil {
					t.Fatal(err)
				}
				c := newCachedReader(&endingUDPSource{buf.MultiBuffer{b}, input == "separate"})
				defer c.Interrupt()
				if input == "separate" {
					if _, err := c.Cache(time.Second); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := c.Cache(time.Second); err != io.EOF {
					t.Fatal(err)
				}
				if which == "DNS" {
					d := &dns.UDPReader{Reader: c}
					got, err := d.ReadMessage()
					if err != nil || got != b {
						t.Errorf("got=%v err=%v capacity left=%d", got, err, b.Cap())
					}
					if got != nil {
						got.Release()
					}
					if err := d.Close(); err != nil {
						t.Fatal(err)
					}
					return
				}
				r := &buf.EndpointOverrideReader{Reader: c, OriginalDest: original.Address, Dest: replacement}
				mb, err := r.ReadMultiBuffer()
				defer buf.ReleaseMulti(mb)
				if len(mb) != 1 || mb[0].UDP.Address.String() != replacement.String() {
					t.Errorf("batch=%d destination=%v read=%v", len(mb), original, err)
				}
			})
		}
	}
}
