package xudp_test

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/xudp"
)

// The VLESS outbound writes a batch with one nil buffer to have Vision pad a
// header whose first payload did not come in time.
func TestPacketWriterSkipsANilBuffer(t *testing.T) {
	var frames buf.MultiBufferContainer
	dialed := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 53)
	writer := xudp.NewPacketWriter(&frames, dialed, [8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err := writer.WriteMultiBuffer(make(buf.MultiBuffer, 1)); err != nil {
		t.Fatal(err)
	}
	if frames.Len() != 0 {
		t.Fatalf("got %d bytes, want 0", frames.Len())
	}
}
