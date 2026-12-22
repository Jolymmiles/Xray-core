package xdrive

import (
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/tls"
)

var remoteServices = []string{"google-drive", "Google Drive", "s3", "template"}

// The PING of an idle HTTP/2 connection is visible to an observer, so by
// default it waits as long as Chrome's, for every service. PingTimeout stays
// at net/http's 15 s.
func TestServiceClientPingsAsChromeDoes(t *testing.T) {
	for _, service := range remoteServices {
		for period, want := range map[int64]time.Duration{0: xnet.ChromeH2KeepAlivePeriod, 20: 20 * time.Second, -1: 0} {
			settings := &internet.MemoryStreamConfig{ProtocolSettings: &Config{Service: service, Xmux: &splithttp.XmuxConfig{HKeepAlivePeriod: period}}}
			transport := newServiceClient(context.Background(), new(sync.Map), settings, 5*time.Second, 8).Transport.(*serviceTransport)
			for name, h2 := range map[string]*http.HTTP2Config{"primary": transport.secure.(*http.Transport).HTTP2, "parallel": transport.parallel.HTTP2} {
				if h2.SendPingTimeout != want || h2.PingTimeout != 0 {
					t.Errorf("%s, hKeepAlivePeriod %d: the %s transport pings after %v and waits %v, want %v and the default", service, period, name, h2.SendPingTimeout, h2.PingTimeout, want)
				}
			}
		}
		for period, want := range map[int64]time.Duration{0: 0, 20: 20 * time.Second, -1: 0} {
			settings := &internet.MemoryStreamConfig{
				ProtocolSettings: &Config{Service: service, Xmux: &splithttp.XmuxConfig{HKeepAlivePeriod: period}},
				SecuritySettings: &tls.Config{NextProtocol: []string{"h3"}},
			}
			transport := newServiceClient(context.Background(), new(sync.Map), settings, 5*time.Second, 8).Transport.(*serviceTransport)
			if got := transport.secure.(*http3.Transport).QUICConfig.KeepAlivePeriod; got != want {
				t.Errorf("%s, hKeepAlivePeriod %d: h3 is kept alive every %v, want %v", service, period, got, want)
			}
		}
	}
}

// HTTP/3 looks like Chrome's, with its zero-length source connection ID.
// Google Drive is the exception: its server sends a client with Chrome's
// ClientHello no intermediate certificates.
func TestServiceClientParrotsChromeOverH3ExceptForDrive(t *testing.T) {
	for _, service := range remoteServices {
		for _, disabled := range []bool{false, true} {
			want := !disabled && (service == "s3" || service == "template")
			conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			dest := xnet.DestinationFromAddr(conn.LocalAddr())
			ctx, cancel := context.WithCancel(context.Background())
			client := newServiceClient(ctx, new(sync.Map), &internet.MemoryStreamConfig{
				Destination: &dest, ProtocolSettings: &Config{Service: service}, QuicParams: &internet.QuicParams{DisableChromeParrot: disabled},
				SecuritySettings: &tls.Config{NextProtocol: []string{"h3"}},
			}, time.Minute, 8)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if resp, err := client.Get("https://service.example/"); err == nil {
					resp.Body.Close()
				}
			}()
			packet := make([]byte, 2048)
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, _, err := conn.ReadFrom(packet)
			cancel()
			<-done
			_ = conn.Close()
			if err != nil {
				t.Fatal(err)
			}
			// RFC 8999: flags, version, then both connection IDs behind their lengths.
			packet = packet[5:n]
			source := int(packet[1+int(packet[0])])
			parrots := client.Transport.(*serviceTransport).secure.(*http3.Transport).QUICConfig.ChromeParrot
			if parrots != want || (source == 0) != want {
				t.Errorf("%s, disableChromeParrot %v: ChromeParrot %v, source connection ID of %d bytes, want ChromeParrot %v", service, disabled, parrots, source, want)
			}
		}
	}
}
