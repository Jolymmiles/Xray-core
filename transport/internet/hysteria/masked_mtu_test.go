package hysteria_test

import (
	"context"
	"errors"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// narrowPath relays the datagrams of one client to server and drops those of
// the server that a path of mtu bytes takes only in fragments, as a router does
// where the server forbids fragmentation.
func narrowPath(t *testing.T, server net.Port, mtu int) net.Port {
	t.Helper()
	front, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	back, err := stdnet.DialUDP("udp4", nil, &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: int(server)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })
	client := make(chan *stdnet.UDPAddr, 1)
	failed := func(err error) {
		if !errors.Is(err, stdnet.ErrClosed) {
			t.Log("the relay failed: ", err)
		}
	}
	go func() {
		defer close(client)
		p := make([]byte, 65536)
		for first := true; ; first = false {
			n, addr, err := front.ReadFromUDP(p)
			if err != nil {
				failed(err)
				return
			}
			if first {
				client <- addr
			}
			if _, err := back.Write(p[:n]); err != nil {
				failed(err)
				return
			}
		}
	}()
	go func() {
		addr, ok := <-client
		if !ok {
			return
		}
		p := make([]byte, 65536)
		for {
			n, err := back.Read(p)
			if err != nil {
				failed(err)
				return
			}
			if n+20+8 > mtu {
				continue
			}
			if _, err := front.WriteToUDP(p[:n], addr); err != nil {
				failed(err)
				return
			}
		}
	}()
	return net.Port(front.LocalAddr().(*stdnet.UDPAddr).Port)
}

// A server that forbids fragmentation behind its mask still reaches a client
// over the 1280 bytes of a tunnel such as WARP's.
func TestMaskedServerReachesNarrowPaths(t *testing.T) {
	for name, mask := range map[string]internet.UDPMask{
		"salamander": &salamander.Config{Password: "password"},
		"gecko":      &salamander.GeckoConfig{Password: "password"},
	} {
		t.Run(name, func(t *testing.T) {
			certificate, hash := cert.MustGenerate(nil, cert.CommonName("localhost"))
			settings := &internet.MemoryStreamConfig{
				ProtocolName:     "hysteria",
				ProtocolSettings: &hysteria.Config{Auth: "password", MasqType: "404", UdpIdleTimeout: 60},
				SecurityType:     "tls",
				SecuritySettings: &tls.Config{Certificate: []*tls.Certificate{tls.ParseCertificate(certificate)}, PinnedPeerCertSha256: [][]byte{hash[:]}},
				FinalMask:        internet.NewFinalMask(nil, []internet.UDPMask{mask}, nil),
			}
			listener, err := hysteria.Listen(context.Background(), net.LocalHostIP, 0, settings, func(_ context.Context, conn stat.Connection) {
				go func() {
					defer conn.Close()
					io.Copy(conn, conn)
				}()
			})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := narrowPath(t, net.Port(listener.Addr().(*stdnet.UDPAddr).Port), 1280)
			dialer, err := hysteria.NewDialer(context.Background(), settings)
			if err != nil {
				t.Fatal(err)
			}
			defer dialer.(io.Closer).Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := dialer.Dial(ctx, net.TCPDestination(net.LocalHostIP, port))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			wrote := make(chan error, 1)
			go func() {
				_, err := conn.Write(make([]byte, 200_000))
				wrote <- err
			}()
			if n, err := io.ReadFull(conn, make([]byte, 200_000)); err != nil {
				t.Errorf("%d bytes came back: %v", n, err)
			}
			if err := <-wrote; err != nil { // bounded by the deadline of conn
				t.Error(err)
			}
		})
	}
}
