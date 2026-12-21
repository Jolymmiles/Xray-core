package raw

import (
	"context"
	stdnet "net"
	"sync/atomic"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
)

// closeCountingMask wraps the listener the way a listening TCP mask does and
// counts the Close calls that reach it.
type closeCountingMask struct {
	stdnet.Listener
	closes atomic.Int32
}

func (*closeCountingMask) WrapConnClient(context.Context, stdnet.Conn, *xnet.Destination, *internet.MaskDialer) (stdnet.Conn, error) {
	panic("not dialed")
}

func (*closeCountingMask) WrapConnServer(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
	return conn, nil
}

func (m *closeCountingMask) Listen(listener stdnet.Listener) (stdnet.Listener, error) {
	m.Listener = listener
	return m, nil
}

func (m *closeCountingMask) Close() error {
	m.closes.Add(1)
	return m.Listener.Close()
}

// ListenTCP has one owner for the listener on its error paths: the deferred
// close. Upstream's explicit close after a bad header doubled it.
func TestListenTCPClosesTheListenerOnceOnABadHeader(t *testing.T) {
	mask := new(closeCountingMask)
	settings := &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{HeaderSettings: &serial.TypedMessage{Type: "xray.invalid.Header"}},
		FinalMask:        internet.NewFinalMask([]internet.TCPMask{mask}, nil, nil),
	}
	listener, err := ListenTCP(t.Context(), xnet.LocalHostIP, tcp.PickPort(), settings, nil)
	if err == nil {
		_ = listener.Close()
		t.Fatal("ListenTCP accepted an unknown header type")
	}
	if got := mask.closes.Load(); got != 1 {
		t.Fatalf("the listener was closed %d times, want 1", got)
	}
}
