package internet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	stdnet "net"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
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
						if err != nil {
							t.Fatal(err)
						}
						if string(p[:n]) != message || from.Port != to {
							t.Fatalf("%q from port %d, want %q from port %d", p[:n], from.Port, message, to)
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
	client := newUDPClient(t) // most of whose datagrams nobody takes
	for range 2 * udpBatchSize {
		if _, err := client.WriteToUDP([]byte("x"), &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(ports[1])}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read goes on beside datagrams")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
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

// Strangers who send to every port of a wide range do not fill the memory: the
// sockets keep what finds no batch, and all of it is read in the end.
func TestUDPPortsBoundTheirBatches(t *testing.T) {
	ports := freeUDPPorts(t, 4*udpBatches)
	conn := listenPorts(t, "127.0.0.1", ports)
	client := newUDPClient(t)
	for _, port := range ports {
		if _, err := client.WriteToUDP([]byte("x"), &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(port)}); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); len(conn.idle) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d batches are idle beside %d ports with a datagram", len(conn.idle), len(ports))
		}
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for range ports {
		if _, _, err := conn.ReadFrom(make([]byte, 10)); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); len(conn.idle) < udpBatches; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d batches came back", len(conn.idle), udpBatches)
		}
	}
}

// Go interrupts its threads with signals. A poll that one ended said that a
// silent port can be read, and its reader kept a batch until something came to
// that port; on a wide range that could be all of them.
func TestUDPPortsKeepNoBatchForASilentPort(t *testing.T) {
	conn := newUDPClient(t)
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	tid := make(chan int, 1)
	var wrong atomic.Int32
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tid <- unix.Gettid()
		_ = raw.Control(func(fd uintptr) {
			for range 3000 {
				if readable(fd) {
					wrong.Add(1)
				}
			}
		})
	}()
	thread := <-tid
	for signals := 0; ; signals++ {
		select {
		case <-done:
			if n := wrong.Load(); n != 0 {
				t.Errorf("a silent socket was readable %d times in %d signals", n, signals)
			}
			return
		default:
			_ = unix.Tgkill(unix.Getpid(), thread, unix.SIGURG)
		}
	}
}

// A deadline that is replaced as it passes does not pass for the new one.
func TestReadDeadlineIsReplacedAsItPasses(t *testing.T) {
	d := newReadDeadline()
	for range 1000 {
		d.set(time.Now().Add(20 * time.Microsecond))
		for start := time.Now(); time.Since(start) < 20*time.Microsecond; {
		}
		d.set(time.Now().Add(time.Hour))
		passed := d.wait()
		time.Sleep(time.Microsecond)
		select {
		case <-passed:
			t.Fatal("the new deadline has passed")
		default:
		}
	}
	d.set(time.Time{})
}
