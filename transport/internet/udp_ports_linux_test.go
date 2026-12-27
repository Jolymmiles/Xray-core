package internet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	stdnet "net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/ipv4"
)

// freeUDPPorts returns ports of 127.0.0.1 that were free just now.
func freeUDPPorts(t testing.TB, count int) []net.Port {
	t.Helper()
	var ports []net.Port
	for range count {
		conn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ports = append(ports, net.Port(conn.LocalAddr().(*stdnet.UDPAddr).Port))
	}
	return ports
}

func listenPorts(t testing.TB, ip string, ports []net.Port) *udpPortsConn {
	t.Helper()
	conn, err := FinalMask{}.WithListenPorts(ports).ListenUDP(context.Background(), &net.UDPAddr{IP: stdnet.ParseIP(ip), Port: int(ports[0])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.(*udpPortsConn)
}

func newUDPClient(t testing.TB) *stdnet.UDPConn {
	t.Helper()
	client, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(10 * time.Second))
	return client
}

// A client is answered from the port it sent to last, whatever port that is
// and however the server reads and writes.
func TestUDPPortsAnswerFromThePortOfTheClient(t *testing.T) {
	type answer func(t *testing.T, conn *udpPortsConn) string
	for name, serve := range map[string]answer{
		"ReadFrom": func(t *testing.T, conn *udpPortsConn) string {
			p := make([]byte, 100)
			n, addr, err := conn.ReadFrom(p)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.WriteTo(p[:n], addr); err != nil {
				t.Fatal(err)
			}
			return string(p[:n])
		},
		"ReadBatch": func(t *testing.T, conn *udpPortsConn) string {
			messages := make([]ipv4.Message, 3)
			for i := range messages {
				messages[i].Buffers = [][]byte{make([]byte, 100)}
			}
			n, err := conn.ReadBatch(messages, 0)
			if err != nil || n != 1 {
				t.Fatal(n, err)
			}
			got := messages[0].Buffers[0][:messages[0].N]
			if _, _, err := conn.WriteMsgUDP(got, nil, messages[0].Addr.(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			return string(got)
		},
	} {
		for _, ip := range []string{"127.0.0.1", "::"} { // and mapped addresses
			t.Run(name+" on "+ip, func(t *testing.T) {
				ports := freeUDPPorts(t, 3)
				conn := listenPorts(t, ip, ports)
				conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				clients := []*stdnet.UDPConn{newUDPClient(t), newUDPClient(t)}
				for i, port := range []int{0, 1, 1, 2, 0, 2, 1, 0} {
					for j, client := range clients {
						to := int(ports[(port+j)%len(ports)]) // the two are on different ports
						message := fmt.Sprintf("%d of %d", i, j)
						if _, err := client.WriteToUDP([]byte(message), &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: to}); err != nil {
							t.Fatal(err)
						}
						if got := serve(t, conn); got != message {
							t.Fatalf("the server read %q, want %q", got, message)
						}
						p := make([]byte, 100)
						n, from, err := client.ReadFromUDP(p)
						if err != nil || string(p[:n]) != message || from.Port != to {
							t.Fatalf("%q from port %d, %v; want %q from port %d", p[:n], from.Port, err, message, to)
						}
					}
				}
			})
		}
	}
}

// What one socket received at once is handed on whole and in order, also to a
// reader that takes less at a time.
func TestUDPPortsHandOnWholeBatches(t *testing.T) {
	ports := freeUDPPorts(t, 2)
	conn := listenPorts(t, "127.0.0.1", ports)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	client := newUDPClient(t)
	const count = 40
	for i := range count {
		if _, err := client.WriteToUDP(bytes.Repeat([]byte{byte(i)}, 1400), &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(ports[1])}); err != nil {
			t.Fatal(err)
		}
	}
	messages := make([]ipv4.Message, 3)
	for i := range messages {
		messages[i].Buffers = [][]byte{make([]byte, 1452)}
	}
	for read := 0; read < count; {
		n, err := conn.ReadBatch(messages, 0)
		if err != nil || n == 0 {
			t.Fatal(n, err)
		}
		for _, m := range messages[:n] {
			if got := m.Buffers[0][:m.N]; !bytes.Equal(got, bytes.Repeat([]byte{byte(read)}, 1400)) {
				t.Fatalf("datagram %d is another or cut: %d bytes of %d", read, m.N, got[0])
			}
			read++
		}
	}
}

func TestUDPPortsReadDeadlineAndClose(t *testing.T) {
	ports := freeUDPPorts(t, 2)
	conn := listenPorts(t, "127.0.0.1", ports)
	read := func() error {
		_, _, err := conn.ReadFrom(make([]byte, 10))
		return err
	}
	conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if err := read(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a deadline that comes: %v", err)
	}
	if err := read(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a deadline that has passed: %v", err)
	}
	conn.SetReadDeadline(time.Time{})
	ended := make(chan error, 1)
	go func() { ended <- read() }()
	select {
	case err := <-ended:
		t.Fatalf("a read without a deadline ended: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	client := newUDPClient(t) // whose datagram nobody takes
	for range 2 * udpBatchSize {
		client.WriteToUDP([]byte("x"), &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(ports[1])})
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	for conn.batch != nil { // read before
		if err := read(); err != nil {
			t.Fatal(err)
		}
	}
	if err := read(); !errors.Is(err, stdnet.ErrClosed) {
		t.Errorf("a read after Close: %v", err)
	}
	listenPorts(t, "127.0.0.1", ports) // all are free again
}

// A port that is taken fails the listener, which then keeps none.
func TestUDPPortsFailTogether(t *testing.T) {
	ports := freeUDPPorts(t, 3)
	taken, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(ports[2])})
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	if _, err := listenUDPPorts(context.Background(), &net.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)}, ports, nil); err == nil {
		t.Fatal("listens on a port that is taken")
	}
	listenPorts(t, "127.0.0.1", ports[:2])
}

// Spoofed senders do not fill the memory.
func TestUDPPortsRememberABoundedNumberOfClients(t *testing.T) {
	conn := listenPorts(t, "127.0.0.1", freeUDPPorts(t, 2))
	for i := range udpPortsHomes + 1000 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		conn.settle([]ipv4.Message{{Addr: stdnet.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 1))}}, conn.sockets[1])
	}
	if n := len(conn.homes); n != udpPortsHomes {
		t.Fatalf("%d clients are remembered, want %d", n, udpPortsHomes)
	}
	last := stdnet.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, 3, 231}), 1))
	if conn.home(last) != conn.sockets[1] {
		t.Error("the last client is forgotten")
	}
	conn.settle([]ipv4.Message{{Addr: last}}, conn.sockets[0])
	if n := len(conn.homes); n != udpPortsHomes-1 || conn.home(last) != conn.sockets[0] {
		t.Errorf("a client that is back on the first port is still remembered, %d in all", n)
	}
}
