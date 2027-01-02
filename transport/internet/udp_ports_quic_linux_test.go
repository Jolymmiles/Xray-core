package internet

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	stdnet "net"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

// natClient is the socket of a client behind a NAT: what it sends goes to one
// port of the server, and it gets only what comes from there.
type natClient struct {
	*stdnet.UDPConn
	port atomic.Int32
	last atomic.Pointer[[]byte] // what it sent last
}

func (c *natClient) WriteTo(p []byte, addr stdnet.Addr) (int, error) {
	sent := bytes.Clone(p)
	c.last.Store(&sent)
	return c.WriteToUDP(p, &stdnet.UDPAddr{IP: addr.(*stdnet.UDPAddr).IP, Port: int(c.port.Load())})
}

func (c *natClient) ReadFrom(p []byte) (int, stdnet.Addr, error) {
	for {
		n, addr, err := c.ReadFromUDP(p)
		if err != nil {
			return n, nil, err
		}
		if addr.Port == int(c.port.Load()) {
			return n, addr, nil
		}
	}
}

// quicOnPorts connects a client to the first port of a QUIC server on conn and
// opens a stream, of which the server has read "hello".
func quicOnPorts(t *testing.T, ctx context.Context, conn stdnet.PacketConn, client *natClient, config *quic.Config) (server *quic.Transport, accepted, opened *quic.Stream) {
	t.Helper()
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	server = &quic.Transport{Conn: conn}
	t.Cleanup(func() { server.Close() })
	listener, err := server.Listen(&gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"x"}}, &quic.Config{DisablePathManager: true, DisablePathMTUDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	transport := &quic.Transport{Conn: struct{ stdnet.PacketConn }{client}}
	t.Cleanup(func() { transport.Close() })
	session, err := transport.Dial(ctx, &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(client.port.Load())}, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.CloseWithError(0, "") })
	if opened, err = session.OpenStreamSync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := opened.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	accept, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if accepted, err = accept.AcceptStream(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(accepted, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	return server, accepted, opened
}

// The answers of a QUIC connection follow the client to another port.
func TestUDPPortsFollowTheClient(t *testing.T) {
	for _, masked := range []bool{false, true} { // a mask hides that there is a UDP socket
		name := "socket"
		if masked {
			name = "masked"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			ports := freeUDPPorts(t, 3)
			var conn stdnet.PacketConn = listenPorts(t, "127.0.0.1", ports)
			if masked {
				conn = struct{ stdnet.PacketConn }{conn}
			}
			client := &natClient{UDPConn: newUDPClient(t)}
			client.port.Store(int32(ports[0]))
			_, accepted, stream := quicOnPorts(t, ctx, conn, client, &quic.Config{
				// A packet sent just before the client changes its port can be read
				// after the first one to the new port, and QUIC goes by the packet it
				// read last (docs/FORK.md). The next keep-alive turns it back.
				KeepAlivePeriod: 50 * time.Millisecond,
			})
			go io.Copy(accepted, accepted)
			stream.SetDeadline(time.Now().Add(5 * time.Second))
			for round := range 60 {
				client.port.Store(int32(ports[round/20]))
				if _, err := stream.Write([]byte("data")); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(stream, make([]byte, 4)); err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
			}
		})
	}
}

// The answers stay where they are when somebody else sends to another port with
// the address of the client: packets of its connection too, if spoiled.
func TestUDPPortsDoNotFollowAForgedAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ports := freeUDPPorts(t, 2)
	client := &natClient{UDPConn: newUDPClient(t)}
	client.port.Store(int32(ports[0]))
	// The client sends nothing by itself, which would turn the answers back.
	server, accepted, stream := quicOnPorts(t, ctx, listenPorts(t, "127.0.0.1", ports), client, &quic.Config{DisablePathMTUDiscovery: true})
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	other := &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(ports[1])}
	marker := []byte{0, 'm', 'a', 'r', 'k'} // no QUIC packet
	canceled, stop := context.WithCancel(ctx)
	stop()
	server.ReadNonQUICPacket(canceled, nil) // the server keeps them from the first call on
	for round := range 40 {
		forged := bytes.Clone(*client.last.Load())
		forged[len(forged)-1] ^= 1
		for _, packet := range [][]byte{forged, marker} {
			if _, err := client.WriteToUDP(packet, other); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := server.ReadNonQUICPacket(ctx, make([]byte, 10)); err != nil { // so the forged one is read
			t.Fatal(err)
		}
		if _, err := accepted.Write([]byte("data")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(stream, make([]byte, 4)); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

// Who asks for the address of a client gets it without the port of the server.
func TestUDPPortsPeer(t *testing.T) {
	ports := freeUDPPorts(t, 2)
	conn := listenPorts(t, "127.0.0.1", ports)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	client := newUDPClient(t)
	for _, port := range ports {
		if _, err := client.WriteToUDP([]byte("x"), &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(port)}); err != nil {
			t.Fatal(err)
		}
		_, addr, err := conn.ReadFrom(make([]byte, 10))
		if err != nil {
			t.Fatal(err)
		}
		if got := UDPPortsPeer(addr).String(); got != client.LocalAddr().String() {
			t.Errorf("on port %d the client is %q, want %q", port, got, client.LocalAddr())
		}
		if got, want := UDPPortsLocal(conn.LocalAddr(), addr).String(), fmt.Sprintf("127.0.0.1:%d", port); got != want {
			t.Errorf("the local address is %q, want %q", got, want)
		}
	}
	// quic-go v0.67 takes over an address only if the IP or the port is another.
	tagged := &net.UDPAddr{IP: stdnet.ParseIP("fe80::1"), Port: 65535 | udpPortMark(65534), Zone: "eth0"}
	if got := UDPPortsPeer(tagged).(*net.UDPAddr); got.Port != 65535 || got.Zone != "eth0" || tagged.Port == got.Port {
		t.Errorf("%v became %v", tagged, got)
	}
}
