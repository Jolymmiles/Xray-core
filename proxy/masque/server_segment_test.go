package masque

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// synAnswer sends a SYN to the device of a server and returns the largest segment that the answer asks for
func synAnswer(t *testing.T, s *Server, src, dst string) int {
	t.Helper()
	packet, pseudo := ipPacket(src, dst), uint32(6+24)
	header := len(packet)
	if packet[0]>>4 == 4 {
		header = 20
		packet = append(packet[:20], make([]byte, 24)...)
		packet[9] = 6
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		binary.BigEndian.PutUint16(packet[10:], 0)
		binary.BigEndian.PutUint16(packet[10:], ^sum(packet[:20], 0))
		pseudo = uint32(sum(packet[12:20], pseudo))
	} else {
		header = 40
		packet = append(packet[:40], make([]byte, 24)...)
		packet[6] = 6
		binary.BigEndian.PutUint16(packet[4:], 24)
		pseudo = uint32(sum(packet[8:40], pseudo))
	}
	segment := packet[header:]
	binary.BigEndian.PutUint16(segment, 1234)
	binary.BigEndian.PutUint16(segment[2:], 443)
	segment[12], segment[13] = 6<<4, 2
	binary.BigEndian.PutUint16(segment[14:], 65535)
	copy(segment[20:], []byte{2, 4, 1440 >> 8, 1440 & 0xff})
	binary.BigEndian.PutUint16(segment[16:], ^sum(segment, pseudo))

	answer := make(chan []byte, 1)
	go func() {
		b, sizes := make([]byte, 2000), []int{0}
		if _, err := s.dev.Read([][]byte{b}, sizes, 0); err == nil {
			answer <- b[:sizes[0]]
		}
	}()
	_, err := s.dev.Write([][]byte{packet}, 0)
	require.NoError(t, err)
	select {
	case b := <-answer:
		require.Equal(t, byte(2|16), b[header+13], "not a SYN-ACK")
		require.Equal(t, []byte{2, 4}, b[header+20:header+22])
		return int(binary.BigEndian.Uint16(b[header+22:]))
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to the SYN")
		return 0
	}
}

func sum(b []byte, s uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// A QUIC connection starts with packets of 1200 bytes at least and finds out later whether larger ones arrive. Until
// then the client drops what does not fit, so the segments of its first request have to
func TestServerAsksForSegmentsThatFitTheFirstPackets(t *testing.T) {
	// one byte of flags, an ID of 20 bytes, four of the number and 16 of the seal, and the head of the datagram
	const fits = 1200 - 1 - 20 - 4 - 16 - 3 - 2
	local := []netip.Addr{netip.MustParseAddr("10.13.0.1"), netip.MustParseAddr("fd00::1")}
	for _, mtu := range []int{1280, 1400, 1000} {
		s := new(Server)
		dev, err := newDevice(t.Context(), local, mtu, s)
		require.NoError(t, err)
		s.dev = dev
		most := min(fits, mtu)
		require.LessOrEqual(t, synAnswer(t, s, "10.13.0.2", "1.1.1.1"), most-40)
		require.Greater(t, synAnswer(t, s, "10.13.0.2", "1.1.1.2"), most-40-16)
		require.LessOrEqual(t, synAnswer(t, s, "fd00::2", "2606:4700:4700::1111"), most-60)
		require.NoError(t, dev.Close())
	}
}
