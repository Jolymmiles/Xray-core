package header

import (
	"encoding/binary"
	"sync"
	"testing"
)

// One header serves all connections of a listener, which write at once. Each
// packet is to have a number of its own (run with -race too).
func TestHeadersOfConcurrentWrites(t *testing.T) {
	for name, c := range map[string]struct {
		id     HeaderID
		number func(b []byte) uint32
	}{
		"dtls":   {DTLS, func(b []byte) uint32 { return binary.BigEndian.Uint32(b[7:]) }},
		"srtp":   {SRTP, func(b []byte) uint32 { return uint32(binary.BigEndian.Uint16(b[2:])) }},
		"wechat": {WECHAT, func(b []byte) uint32 { return binary.BigEndian.Uint32(b[2:]) }},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := NewConnServer(&Config{ID: int32(c.id)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			const writers, packets = 4, 10000
			var numbers [writers][packets]uint32
			var writing sync.WaitGroup
			for w := range writers {
				writing.Go(func() {
					b := make([]byte, 64)
					for i := range packets {
						if _, err := conn.WriteTo(b, nil); err != nil {
							t.Error(err)
						}
						numbers[w][i] = c.number(b)
					}
				})
			}
			writing.Wait()
			seen := make(map[uint32]bool)
			for w := range writers {
				for _, n := range numbers[w] {
					seen[n] = true
				}
			}
			if len(seen) != writers*packets {
				t.Errorf("%d packets have %d numbers", writers*packets, len(seen))
			}
		})
	}
}

// What the peer and an observer see of the counters stays as it was.
func TestHeadersCountAsBefore(t *testing.T) {
	for name, c := range map[string]struct {
		id   HeaderID
		want [3][]byte
	}{
		"dtls": {DTLS, [3][]byte{
			{23, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			{23, 254, 253, 0, 0, 0, 0, 0, 0, 0, 1, 0, 17},
			{23, 254, 253, 0, 0, 0, 0, 0, 0, 0, 2, 0, 34},
		}},
		"srtp": {SRTP, [3][]byte{{0, 0, 0, 1}, {0, 0, 0, 2}, {0, 0, 0, 3}}},
		"wechat": {WECHAT, [3][]byte{
			{0xa1, 8, 0, 0, 0, 1, 0, 16, 17, 24, 48, 34, 48},
			{0xa1, 8, 0, 0, 0, 2, 0, 16, 17, 24, 48, 34, 48},
			{0xa1, 8, 0, 0, 0, 3, 0, 16, 17, 24, 48, 34, 48},
		}},
	} {
		conn, err := NewConnServer(&Config{ID: int32(c.id)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i, want := range c.want {
			b := make([]byte, len(want))
			if _, err := conn.WriteTo(b, nil); err != nil || string(b) != string(want) {
				t.Errorf("%s: packet %d has the header %v, %v, want %v", name, i, b, err, want)
			}
		}
	}
}
