package splithttp

import (
	"context"
	gotls "crypto/tls"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2/hpack"
)

// The settings of h2 and the headers have to be of the browser that the fingerprint of TLS is of.
func TestBrowserOfFingerprint(t *testing.T) {
	ct, hash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	pair, err := gotls.X509KeyPair(ct.ToPEM())
	common.Must(err)
	for fingerprint, want := range map[string]struct {
		window uint32
		agent  string
	}{"": {6 << 20, "Chrome/"}, "firefox": {128 << 10, "Firefox/"}, "hellofirefox_148": {128 << 10, "Firefox/"}, "safari": {2 << 20, "Macintosh; "}} {
		t.Run("fingerprint="+fingerprint, func(t *testing.T) {
			tcp, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.LocalHostIP.IP()})
			common.Must(err)
			defer tcp.Close()
			common.Must(tcp.SetDeadline(time.Now().Add(10 * time.Second)))
			ln := gotls.NewListener(tcp, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2"}})
			client := createHTTPClient(context.Background(), net.DestinationFromAddr(ln.Addr()), &internet.MemoryStreamConfig{
				ProtocolSettings: &Config{}, SecurityType: "tls",
				SecuritySettings: &tls.Config{Fingerprint: fingerprint, PinnedPeerCertSha256: [][]byte{hash[:]}},
			}, nil)
			go client.OpenStream(context.Background(), "https://localhost/", "", nil, false)
			conn, err := ln.Accept()
			common.Must(err)
			defer conn.Close()
			common.Must(conn.SetDeadline(time.Now().Add(10 * time.Second)))
			preface := make([]byte, len(http2.ClientPreface))
			if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != http2.ClientPreface {
				t.Fatalf("preface %q, %v", preface, err)
			}
			fr := http2.NewFramer(nil, conn)
			fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
			settings := false
			for {
				f, err := fr.ReadFrame()
				if err != nil {
					t.Fatal(err)
				}
				if _, first := f.(*http2.SettingsFrame); !first && !settings {
					t.Fatalf("the first frame is %v, want SETTINGS", f)
				}
				switch f := f.(type) {
				case *http2.SettingsFrame:
					settings = true
					if v, _ := f.Value(http2.SettingInitialWindowSize); v != want.window {
						t.Errorf("INITIAL_WINDOW_SIZE %d, want %d", v, want.window)
					}
				case *http2.MetaHeadersFrame:
					var agents []string
					for _, h := range f.RegularFields() {
						if h.Name == "user-agent" {
							agents = append(agents, h.Value)
						}
					}
					if len(agents) != 1 || !strings.Contains(agents[0], want.agent) {
						t.Errorf("user-agent %q, want one with %s", agents, want.agent)
					}
					return
				}
			}
		})
	}
}
