package hysteria

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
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
				body, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil {
					t.Fatalf("%s body: %v", method, err)
				}
				if method == http.MethodConnect {
					assertStockMethodNotAllowed(t, response, body)
					continue
				}
				if response.StatusCode != http.StatusOK {
					t.Errorf("%s got %d, want %d", method, response.StatusCode, http.StatusOK)
				}
			}
		})
	}
}

// assertStockMethodNotAllowed pins the whole 405 a prober sees, which is
// official Hysteria's (http.Error in rejectConnect): its status, its headers
// (the HTTP/3 server adds Content-Length; no Allow), and its body. Only Date
// varies.
func assertStockMethodNotAllowed(t *testing.T, response *http.Response, body []byte) {
	t.Helper()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("CONNECT got %d, want %d", response.StatusCode, http.StatusMethodNotAllowed)
	}
	want := http.Header{
		"Content-Length":         {"19"},
		"Content-Type":           {"text/plain; charset=utf-8"},
		"X-Content-Type-Options": {"nosniff"},
	}
	got := response.Header.Clone()
	got.Del("Date")
	if len(got) != len(want) {
		t.Errorf("CONNECT headers = %v, want %v and Date", got, want)
	}
	for name, values := range want {
		if fmt.Sprint(got.Values(name)) != fmt.Sprint(values) {
			t.Errorf("CONNECT %s = %q, want %q", name, got.Values(name), values)
		}
	}
	if allow := got.Values("Allow"); len(allow) != 0 {
		t.Errorf("CONNECT Allow = %q, want none, as official Hysteria", allow)
	}
	if string(body) != "Method Not Allowed\n" {
		t.Errorf("CONNECT body = %q, want %q", body, "Method Not Allowed\n")
	}
}
