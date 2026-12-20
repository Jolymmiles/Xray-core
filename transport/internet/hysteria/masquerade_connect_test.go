package hysteria

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// A prober's CONNECT gets 405 from the string and file masquerades, as from a
// web server that is no forward proxy (Hysteria 2.14.1, apernet/hysteria#1744);
// their 200 read as an open tunnel. Other methods keep the masquerade's answer.
func TestMasqueradeRefusesConnect(t *testing.T) {
	site := t.TempDir()
	if err := os.WriteFile(filepath.Join(site, "index.html"), []byte("site"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, config := range []*Config{
		{Auth: "test", MasqType: "string", MasqString: "site"},
		{Auth: "test", MasqType: "file", MasqFile: site},
	} {
		t.Run(config.MasqType, func(t *testing.T) {
			settings := hysteriaTestSettings(t)
			settings.ProtocolSettings = config
			port := reserveHysteriaUDPPort(t)
			listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), settings, func(context.Context, stat.Connection) {})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()

			transport := &http3.Transport{TLSClientConfig: &gotls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true, // #nosec G402 -- generated test certificate
				NextProtos:         []string{"h3"},
			}}
			defer transport.Close()
			client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
			for _, method := range []string{http.MethodGet, http.MethodConnect} {
				request, err := http.NewRequest(method, fmt.Sprintf("https://127.0.0.1:%d/", port), nil)
				if err != nil {
					t.Fatal(err)
				}
				if method == http.MethodConnect {
					request.Host = "example.org:443"
				}
				response, err := client.Do(request)
				if err != nil {
					t.Fatalf("%s: %v", method, err)
				}
				response.Body.Close()
				want := http.StatusOK
				if method == http.MethodConnect {
					want = http.StatusMethodNotAllowed
				}
				if response.StatusCode != want {
					t.Errorf("%s got %d, want %d", method, response.StatusCode, want)
				}
			}
		})
	}
}
