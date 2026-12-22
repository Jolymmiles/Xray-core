package xdrive

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

var remoteServices = []string{"google-drive", "Google Drive", "s3", "template"}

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
