package freedom

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// addressRecorder keeps the address of every datagram as it was handed over,
// and what it said at that time.
type addressRecorder struct {
	discardUDPConn
	addrs []net.Addr
	said  []string
}

func (r *addressRecorder) WriteTo(p []byte, addr net.Addr) (int, error) {
	r.addrs = append(r.addrs, addr)
	r.said = append(r.said, addr.String())
	return len(p), nil
}

// A full-cone session sends each datagram to its own address. An inbound
// keeps that address in the datagram's pooled buffer, which the next one
// reuses for another address: the writer tells them apart by value, and the
// address it hands to the socket does not change after the write.
func TestPacketWriterSendsEachDatagramToItsAddress(t *testing.T) {
	first, second := net.IPAddress([]byte{192, 0, 2, 7}), net.IPAddress([]byte{192, 0, 2, 8})
	first6 := net.ParseAddress("2001:db8::7")
	destinations := []net.Destination{
		net.UDPDestination(first, 53),
		net.UDPDestination(first, 53),
		net.UDPDestination(second, 53),
		net.UDPDestination(second, 54),
		net.UDPDestination(first, 53),
		net.UDPDestination(first6, 53),
		net.UDPDestination(first, 53),
	}
	recorder := &addressRecorder{}
	writer := NewPacketWriter(context.Background(), &net.PacketConnWrapper{PacketConn: recorder}, &Handler{}, nil, net.Destination{}, destinations[0], nil)
	for _, inline := range []bool{true, false} {
		for _, destination := range destinations {
			b := buf.New()
			b.WriteByte(1)
			switch ip := destination.Address.IP(); {
			case !inline:
				b.UDP = &destination
			case len(ip) == net.IPv4len:
				b.SetManagedUDPIPv4([4]byte(ip), destination.Port)
			default:
				b.SetManagedUDPIPv6([16]byte(ip), destination.Port)
			}
			if err := writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, addr := range recorder.addrs {
		want := destinations[i%len(destinations)].NetAddr()
		if recorder.said[i] != want {
			t.Errorf("datagram %d went to %s, want %s", i, recorder.said[i], want)
		}
		if now := addr.String(); now != want {
			t.Errorf("the address of datagram %d reads %s after later writes, want %s", i, now, want)
		}
	}
}

// Most datagrams of a session go where the one before went. Only the first of
// them takes memory for the socket's address.
func TestPacketWriterAllocatesNoAddressForARepeatedDestination(t *testing.T) {
	writer := NewPacketWriter(context.Background(), &net.PacketConnWrapper{PacketConn: discardUDPConn{}}, &Handler{}, nil, net.Destination{}, net.UDPDestination(net.LocalHostIP, 53), nil).(*PacketWriter)
	b := buf.New()
	defer b.Release()
	for name, set := range map[string]func(){
		"IPv4 in the buffer": func() { b.SetManagedUDPIPv4([4]byte{192, 0, 2, 7}, 53) },
		"IPv6 in the buffer": func() { b.SetManagedUDPIPv6([16]byte{0x20, 1, 0xd, 0xb8, 15: 7}, 53) },
		"IPv4 value":         func() { b.SetManagedUDPDestination(net.UDPDestination(net.IPv4Address([4]byte{192, 0, 2, 9}), 53)) },
	} {
		set()
		if n := testing.AllocsPerRun(100, func() { writer.netAddr(b.UDP) }); n != 0 {
			t.Errorf("%s: %v allocations for the address of a repeated destination, want none", name, n)
		}
	}
}
