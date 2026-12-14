package hysteria

import "testing"

// FragCount is one byte on the wire. A message that needs more than 255
// fragments, such as a whole datagram of up to 65535 bytes against a small
// datagram limit, wrapped the count and indexed past the fragment slice. It
// must be split into at most 255 fragments, or not at all.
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
