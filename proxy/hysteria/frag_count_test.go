package hysteria

import "testing"

// FragCount is one byte on the wire. FragUDPMessage wrapped the count of a
// message that needs more than 255 fragments and indexed past the fragment
// slice. It must split a message into at most 255 fragments, or not at all.
// No server path reaches this: the client fragments through
// UDPWriter.sendFragments, which refuses more than 255 fragments, and QUIC's
// datagram limit splits even a 65535-byte datagram into far fewer. The test
// calls the exported helper with an artificially small limit.
func TestFragUDPMessageFragCountBoundary(t *testing.T) {
	msg := &UDPMessage{PacketID: 1, FragCount: 1, Addr: "a.example:443", Data: make([]byte, 255*10)}
	frags := FragUDPMessage(msg, 10+msg.HeaderSize())
	if len(frags) != 255 {
		t.Fatalf("got %d fragments, want 255", len(frags))
	}
	for i, frag := range frags {
		if frag.FragID != uint8(i) || frag.FragCount != 255 {
			t.Fatalf("frag %d: got FragID=%d FragCount=%d", i, frag.FragID, frag.FragCount)
		}
	}
	if got := len(frags[254].Data); got != 10 {
		t.Fatalf("last fragment size: got %d, want 10", got)
	}

	for _, size := range []int{256 * 10, 65535} {
		msg.Data = make([]byte, size)
		if frags := FragUDPMessage(msg, 10+msg.HeaderSize()); frags != nil {
			t.Fatalf("a message of %d bytes: got %d fragments, want nil", size, len(frags))
		}
	}
}
