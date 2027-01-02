package internet

import (
	"context"
	gotls "crypto/tls"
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
}

func (c *natClient) WriteTo(p []byte, addr stdnet.Addr) (int, error) {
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

// The answers of a QUIC connection follow the client to another port, and stay
// where they are when somebody else sends with its address.
func TestUDPPortsFollowTheClientOnly(t *testing.T) {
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
			certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
			certPEM, keyPEM := certificate.ToPEM()
			pair, err := gotls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			server := &quic.Transport{Conn: conn}
			defer server.Close()
			listener, err := server.Listen(&gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"x"}}, &quic.Config{DisablePathManager: true})
			if err != nil {
				t.Fatal(err)
			}
			go func() { // echoes one stream
				conn, err := listener.Accept(ctx)
				if err != nil {
					return
				}
				if stream, err := conn.AcceptStream(ctx); err == nil {
					io.Copy(stream, stream)
				}
			}()

			client := &natClient{UDPConn: newUDPClient(t)}
			client.port.Store(int32(ports[0]))
			transport := &quic.Transport{Conn: struct{ stdnet.PacketConn }{client}}
			defer transport.Close()
			session, err := transport.Dial(ctx, &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(ports[0])}, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, &quic.Config{
				// A packet sent just before the client changes its port can be read
				// after the first one to the new port, and QUIC goes by the packet it
				// read last (docs/FORK.md). The next keep-alive turns it back.
				KeepAlivePeriod: 50 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer session.CloseWithError(0, "")
			stream, err := session.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			stream.SetDeadline(time.Now().Add(5 * time.Second))
			for round := range 60 {
				client.port.Store(int32(ports[round/20]))
				if _, err := stream.Write([]byte("data")); err != nil {
					t.Fatal(err)
				}
				for _, port := range ports { // from the address of the client
					for range 5 {
						if _, err := client.WriteToUDP([]byte("junk"), &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(port)}); err != nil {
							t.Fatal(err)
						}
					}
				}
				if _, err := io.ReadFull(stream, make([]byte, 4)); err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
			}
		})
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
	}
	// quic-go v0.67 takes over an address only if the IP or the port is another.
	tagged := &net.UDPAddr{IP: stdnet.ParseIP("fe80::1"), Port: 65535 | udpPortMark(65534), Zone: "eth0"}
	if got := UDPPortsPeer(tagged).(*net.UDPAddr); got.Port != 65535 || got.Zone != "eth0" || tagged.Port == got.Port {
		t.Errorf("%v became %v", tagged, got)
	}
}
