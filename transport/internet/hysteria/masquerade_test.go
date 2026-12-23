package hysteria

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Hysteria 2.12.2 lets the masquerade proxy reach a Unix socket through an
// absolute path or a unix: URL, and rejects any other URL that is not HTTP(S)
// when the server starts. A URL that names no socket would otherwise answer
// every unauthenticated probe with 502 Bad Gateway instead of the site the
// server masquerades as.
func TestMasqueradeProxyURL(t *testing.T) {
	tests := []struct {
		url   string
		valid bool
	}{
		{"http://127.0.0.1:8080", true},
		{"https://example.com/base", true},
		{"unix:///run/site.sock", true},
		{"/run/site.sock", true},
		{"", false},
		{"run/site.sock", false},              // relative path
		{"example.com/site", false},           // a host without a scheme
		{"unix://run/site.sock", false},       // host
		{"unix:run/site.sock", false},         // relative opaque path
		{"unix://user@/run/site.sock", false}, // userinfo
		{"unix:///run/site.sock?x=1", false},  // query
		{"unix:///run/site.sock#x", false},    // fragment
		{"ftp://example.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			settings := hysteriaTestSettings(t)
			settings.ProtocolSettings = &Config{Auth: "test", MasqType: "proxy", MasqUrl: tt.url}
			port := reserveHysteriaUDPPort(t)
			listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), settings, func(context.Context, stat.Connection) {})
			if listener != nil {
				_ = listener.Close()
			}
			if tt.valid && err != nil {
				t.Fatalf("Listen rejected masquerade proxy URL %q: %v", tt.url, err)
			}
			if !tt.valid && err == nil {
				t.Fatalf("Listen accepted masquerade proxy URL %q", tt.url)
			}
		})
	}
}

// An unauthenticated HTTP/3 request, as a prober sends, reaches the site behind
// the masquerade proxy's Unix socket with its path and Host intact.
func TestMasqueradeProxyServesUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "site.sock")
	backend, err := stdnet.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	site := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Site", "unix")
			_, _ = io.WriteString(w, r.Host+r.URL.Path)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = site.Serve(backend) }()
	t.Cleanup(func() { _ = site.Close() })

	for _, masqueradeURL := range []string{"unix://" + socketPath, socketPath} {
		t.Run(masqueradeURL, func(t *testing.T) {
			settings := hysteriaTestSettings(t)
			settings.ProtocolSettings = &Config{Auth: "test", MasqType: "proxy", MasqUrl: masqueradeURL}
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
			response, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/probe", port))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("127.0.0.1:%d/probe", port)
			if response.StatusCode != http.StatusOK || response.Header.Get("X-Site") != "unix" || string(body) != want {
				t.Fatalf("probe got %d %q from site %q, want 200 %q from the unix socket", response.StatusCode, body, response.Header.Get("X-Site"), want)
			}
		})
	}
}

// A site that breaks off its answer must not look like one that finished it:
// the visitor sees the stream reset, as a visitor of the site itself sees the
// connection break. Without Content-Length nothing else tells the two apart.
// The QUIC connection goes on.
func TestMasqueradeProxyPassesOnABrokenAnswer(t *testing.T) {
	const half = "half of the page"
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.WriteString(w, half); err != nil {
			t.Error(err)
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
		if r.URL.Path == "/broken" {
			panic(http.ErrAbortHandler)
		}
	}))
	defer site.Close()

	settings := hysteriaTestSettings(t)
	settings.ProtocolSettings = &Config{Auth: "test", MasqType: "proxy", MasqUrl: site.URL}
	listener, err := Listen(context.Background(), xnet.LocalHostIP, 0, settings, func(context.Context, stat.Connection) {})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &gotls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true, // #nosec G402 -- generated test certificate
		NextProtos:         []string{"h3"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	// One connection for all requests: http3.Transport would dial again.
	client := (&http3.Transport{}).NewClientConn(conn)

	get := func(path string) (string, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost"+path, nil)
		if err != nil {
			return "", err
		}
		response, err := client.RoundTrip(request)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return string(body), err
	}
	if body, err := get("/whole"); err != nil || body != half {
		t.Fatalf("a whole answer arrived as %q, %v", body, err)
	}
	// The reset may overtake the part that was sent.
	body, err := get("/broken")
	var reset *quic.StreamError
	if !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeInternalError) {
		t.Fatalf("a broken answer arrived as %q, %v, want a stream reset with H3_INTERNAL_ERROR", body, err)
	}
	if !strings.HasPrefix(half, body) {
		t.Fatalf("a broken answer arrived as %q", body)
	}
	if body, err := get("/whole"); err != nil || body != half {
		t.Fatalf("after a broken answer a whole one arrived as %q, %v", body, err)
	}
}
