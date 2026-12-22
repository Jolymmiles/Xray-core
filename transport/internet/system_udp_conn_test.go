package internet

import (
	"bytes"
	"context"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
)

// listenLoopbackUDP returns a UDP socket on loopback whose reads end within
// five seconds, and a socket connected to it.
func listenLoopbackUDP(t *testing.T) (*stdnet.UDPConn, *stdnet.UDPConn) {
	t.Helper()
	socket, err := stdnet.ListenUDP("udp", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	if err := socket.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	sender, err := stdnet.DialUDP("udp", nil, socket.LocalAddr().(*stdnet.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.Close() })
	return socket, sender
}

// On Windows ListenSystemUDP returns its socket in windowsUDPConn, which skips
// a datagram the socket fails as too long. A reader that drops a datagram its
// read cut short has to read the socket under it: only the flags of
// ReadMsgUDP show the cut where the system cuts instead of failing.
func TestDropCutDatagramsReadsTheSocketUnderTheWindowsWrapper(t *testing.T) {
	socket, sender := listenLoopbackUDP(t)
	conn := dropCutDatagrams(&windowsUDPConn{socket})
	for _, payload := range [][]byte{bytes.Repeat([]byte{'x'}, 9000), []byte("next")} {
		if _, err := sender.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	p := make([]byte, buf.Size)
	n, _, err := conn.ReadFrom(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(p[:n]); got != "next" {
		t.Fatalf("read %d bytes starting %q, want the datagram after the 9000-byte one", n, got[:min(n, 8)])
	}
}

type passThroughUDPMask struct{}

func (passThroughUDPMask) WrapPacketConnClient(_ context.Context, raw stdnet.PacketConn, _ *xnet.Destination, _ *MaskDialer) (stdnet.PacketConn, error) {
	return raw, nil
}

func (passThroughUDPMask) WrapPacketConnServer(_ context.Context, raw stdnet.PacketConn) (stdnet.PacketConn, error) {
	return raw, nil
}

// The UDP hub reads the socket itself when every mask passes its reads
// through, and takes the source of a read as the physical peer only from that
// socket. ListenRawPacket then returns what ListenSystemUDP returned, which
// on Windows is the wrapper.
func TestListenRawPacketKeepsTheSocketUnderTheWindowsWrapper(t *testing.T) {
	socket, _ := listenLoopbackUDP(t)
	fm := NewFinalMask(nil, []UDPMask{passThroughUDPMask{}}, nil)
	fm.baseListenUDP = func(context.Context, stdnet.Addr) (stdnet.PacketConn, error) {
		return &windowsUDPConn{socket}, nil
	}
	conn, err := fm.ListenRawPacket(t.Context(), socket.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := SystemUDPConn(conn); !ok || got != socket {
		t.Fatalf("SystemUDPConn(%T) = %p, %v; want the socket under the wrapper", conn, got, ok)
	}
}

func TestSystemUDPConn(t *testing.T) {
	socket, _ := listenLoopbackUDP(t)
	// A wrapper of another type may read otherwise than the socket, as a
	// mask does, even if it embeds the socket.
	type embedding struct{ *stdnet.UDPConn }
	for _, c := range []struct {
		name string
		conn stdnet.PacketConn
		want *stdnet.UDPConn
	}{
		{"socket", socket, socket},
		{"windows wrapper", &windowsUDPConn{socket}, socket},
		{"other wrapper", embedding{socket}, nil},
		{"nil", nil, nil},
	} {
		if got, ok := SystemUDPConn(c.conn); got != c.want || ok != (c.want != nil) {
			t.Errorf("%s: SystemUDPConn = %p, %v; want %p, %v", c.name, got, ok, c.want, c.want != nil)
		}
	}
}
