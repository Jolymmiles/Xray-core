package kcp_test

import (
	"bytes"
	"context"
	gonet "net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/filter"
	. "github.com/xtls/xray-core/transport/internet/kcp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// listenOnLoopback starts an mKCP listener behind masks and returns it with
// the connections it accepts.
func listenOnLoopback(t *testing.T, masks ...internet.UDPMask) (*Listener, <-chan stat.Connection) {
	t.Helper()
	accepted := make(chan stat.Connection, 4)
	listener, err := NewListener(context.Background(), net.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolName:     "mkcp",
		ProtocolSettings: NewConfig(),
		FinalMask:        internet.NewFinalMask(nil, masks, nil),
	}, func(_ context.Context, conn stat.Connection) {
		accepted <- conn
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener, accepted
}

func acceptOne(t *testing.T, accepted <-chan stat.Connection) stat.Connection {
	t.Helper()
	select {
	case conn := <-accepted:
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	case <-time.After(5 * time.Second):
		t.Fatal("the listener accepted no connection")
		return nil
	}
}

// dataDatagram returns the datagram that opens the conversation conv with
// payload, and the bytes of extra after it.
func dataDatagram(conv uint16, payload, extra []byte) []byte {
	segment := NewDataSegment()
	defer segment.Release()
	segment.Conv = conv
	segment.Data().Write(payload)
	datagram := make([]byte, segment.ByteSize())
	segment.Serialize(datagram)
	return append(datagram, extra...)
}

// mKCP has no checksum over a datagram: its reader takes the segments that
// parse. A datagram longer than the listener's buffer of buf.Size bytes came
// out of the read cut to it, and the segments in its start opened a
// connection. The listener drops such a datagram and serves the next, one that
// fills the buffer exactly.
func TestListenerDropsDatagramsLongerThanItsBuffer(t *testing.T) {
	rules, err := geodata.ParseIPRules([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	overhead := len(dataDatagram(0, nil, nil))
	cut := dataDatagram(1, bytes.Repeat([]byte{1}, buf.Size-overhead), []byte{0})
	want := bytes.Repeat([]byte{2}, buf.Size-overhead)
	full := dataDatagram(2, want, nil)

	for _, tc := range []struct {
		name  string
		masks []internet.UDPMask
	}{
		{name: "socket"},
		{name: "masked", masks: []internet.UDPMask{&filter.Config{AllowedSourceIps: rules}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, accepted := listenOnLoopback(t, tc.masks...)
			client, err := gonet.DialUDP("udp4", nil, listener.Addr().(*gonet.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			for _, datagram := range [][]byte{cut, full} {
				if n, err := client.Write(datagram); err != nil || n != len(datagram) {
					t.Fatalf("wrote %d bytes of a datagram of %d: %v", n, len(datagram), err)
				}
			}

			conn := acceptOne(t, accepted)
			got := make([]byte, buf.Size)
			n, err := conn.Read(got)
			if err != nil || !bytes.Equal(got[:n], want) {
				t.Fatalf("the connection read %d bytes of %#x, %v; want %d of %#x", n, got[0], err, len(want), want[0])
			}
			if sessions := listener.ActiveConnections(); sessions != 1 {
				t.Fatalf("the listener holds %d sessions, want only that of the whole datagram", sessions)
			}
		})
	}
}

// tooLongMask fails the first read of the socket it wraps as Windows fails one
// that cut a datagram short, with a "message too long" error.
type tooLongMask struct{}

type tooLongConn struct {
	net.PacketConn
	failed bool
}

func (tooLongMask) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *net.Destination, _ *internet.MaskDialer) (net.PacketConn, error) {
	return conn, nil
}

func (tooLongMask) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return &tooLongConn{PacketConn: conn}, nil
}

func (c *tooLongConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if !c.failed {
		c.failed = true
		return len(p), nil, &gonet.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("wsarecvfrom", syscall.EMSGSIZE)}
	}
	return c.PacketConn.ReadFrom(p)
}

// The listener stopped serving on any read error, so on Windows one long
// datagram from anyone ended the inbound until a restart.
func TestListenerServesOnAfterAReadOfATooLongDatagram(t *testing.T) {
	listener, accepted := listenOnLoopback(t, tooLongMask{})
	client, err := gonet.DialUDP("udp4", nil, listener.Addr().(*gonet.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Write(dataDatagram(1, []byte("ping"), nil)); err != nil {
		t.Fatal(err)
	}
	conn := acceptOne(t, accepted)
	got := make([]byte, buf.Size)
	if n, err := conn.Read(got); err != nil || string(got[:n]) != "ping" {
		t.Fatalf("the connection read %q, %v; want %q", got[:n], err, "ping")
	}
}
