package splithttp

import (
	"bufio"
	"context"
	gotls "crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	stdnet "net"
	"net/http"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/http2"

	xhttp2 "github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// The XHTTP client's HTTP/2 preface is visible to whoever terminates its TLS,
// such as a CDN. The client runs on common/http2 since 58d5fcd6 and imitates
// Chromium since 0d9a2f51, as upstream builds do: Chromium's SETTINGS in its
// order, without MAX_FRAME_SIZE, and a 15 MiB connection window. Before, it
// advertised Go's defaults with a 1 MiB MAX_FRAME_SIZE. A change here changes
// the client's fingerprint and needs a camouflage assessment (docs/FORK.md).

func TestHTTP2ClientPrefaceSettings(t *testing.T) {
	certificate, certificateHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	key, err := x509.ParsePKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{certificate.Certificate}, PrivateKey: key}},
		NextProtos:   []string{"h2"},
	}

	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	prefaces := make(chan clientPreface, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			prefaces <- clientPreface{err: err}
			return
		}
		defer conn.Close()
		prefaces <- readClientPreface(gotls.Server(conn, serverConfig))
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-serverDone
	})

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: &Config{H2Flow: &H2FlowConfig{Mode: 2}}, // stock HTTP/2 wiring, whatever XRAY_XHTTP_FLOW says
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{
			ServerName:           "localhost",
			Fingerprint:          "chrome",
			PinnedPeerCertSha256: [][]byte{certificateHash[:]},
		},
	}
	port := listener.Addr().(*stdnet.TCPAddr).Port
	client := createHTTPClient(context.Background(), net.TCPDestination(net.LocalHostIP, net.Port(port)), streamSettings, nil).(*DefaultDialerClient)
	// Several ALPN protocols: the client takes the one the server picks, h2.
	if _, ok := client.client.Transport.(*xhttp2.ALPNTransport); !ok {
		t.Fatalf("XHTTP client transport is %T, want ALPN negotiation", client.client.Transport)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil)
		if err != nil {
			return
		}
		if response, err := client.client.Do(request); err == nil {
			_ = response.Body.Close()
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-requestDone
	})

	var preface clientPreface
	select {
	case preface = <-prefaces:
	case <-ctx.Done():
		t.Fatal("XHTTP client sent no HTTP/2 preface before the deadline")
	}
	if preface.err != nil {
		t.Fatalf("read XHTTP client preface: %v", preface.err)
	}
	wantSettings := []http2.Setting{
		{ID: http2.SettingHeaderTableSize, Val: 64 << 10},
		{ID: http2.SettingEnablePush, Val: 0},
		{ID: http2.SettingInitialWindowSize, Val: 6 << 20},
		{ID: http2.SettingMaxHeaderListSize, Val: 256 << 10},
	}
	if !slices.Equal(preface.settings, wantSettings) {
		t.Errorf("XHTTP client SETTINGS %v, want %v", preface.settings, wantSettings)
	}
	// A connection window of 15 MiB in all, as Chrome raises the initial 65535.
	if want := uint32(15<<20 - 65535); preface.connectionWindowIncrement != want {
		t.Errorf("XHTTP client connection WINDOW_UPDATE increment %d, want %d", preface.connectionWindowIncrement, want)
	}
}

type clientPreface struct {
	settings                  []http2.Setting
	connectionWindowIncrement uint32
	err                       error
}

// readClientPreface completes the TLS handshake and reads the client's
// connection preface: the magic string, its SETTINGS frame and the
// connection-level WINDOW_UPDATE that follows it.
func readClientPreface(conn *gotls.Conn) clientPreface {
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return clientPreface{err: err}
	}
	if err := conn.Handshake(); err != nil {
		return clientPreface{err: err}
	}
	reader := bufio.NewReader(conn)
	magic := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(reader, magic); err != nil {
		return clientPreface{err: err}
	}
	if string(magic) != http2.ClientPreface {
		return clientPreface{err: errors.New("bad HTTP/2 client magic")}
	}
	framer := http2.NewFramer(io.Discard, reader)
	frame, err := framer.ReadFrame()
	if err != nil {
		return clientPreface{err: err}
	}
	settingsFrame, ok := frame.(*http2.SettingsFrame)
	if !ok || settingsFrame.IsAck() {
		return clientPreface{err: errors.New("first client frame is not SETTINGS: " + frame.Header().String())}
	}
	var preface clientPreface
	_ = settingsFrame.ForeachSetting(func(setting http2.Setting) error {
		preface.settings = append(preface.settings, setting)
		return nil
	})
	frame, err = framer.ReadFrame()
	if err != nil {
		return clientPreface{err: err}
	}
	windowUpdate, ok := frame.(*http2.WindowUpdateFrame)
	if !ok || windowUpdate.StreamID != 0 {
		return clientPreface{err: errors.New("second client frame is not a connection WINDOW_UPDATE: " + frame.Header().String())}
	}
	preface.connectionWindowIncrement = windowUpdate.Increment
	return preface
}

// With h2Flow on, the XHTTP client's governor shows a stock HTTP/2 server a
// small window and hands on the credit its HTTP/2 stack returns as it reads.
// The stack imitates Chromium, which returns a stream's window only at half
// of its 6 MiB: under the governor it returns it as it reads, or the server
// stops at the first 65535 bytes and the download never ends.
func TestGovernedXHTTPClientDownloadsFromAStockServer(t *testing.T) {
	for _, fingerprint := range []string{"chrome", "firefox", "safari"} {
		t.Run(fingerprint, func(t *testing.T) { governedDownloadFromAStockServer(t, fingerprint) })
	}
}

func governedDownloadFromAStockServer(t *testing.T, fingerprint string) {
	certificate, certificateHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	key, err := x509.ParsePKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	const size = 8 << 20
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.CopyN(w, zeroReader{}, size)
		}),
		TLSConfig: &gotls.Config{
			Certificates: []gotls.Certificate{{Certificate: [][]byte{certificate.Certificate}, PrivateKey: key}},
			NextProtos:   []string{"h2"},
		},
	}
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.ServeTLS(listener, "", "")
	}()
	t.Cleanup(func() {
		_ = server.Close()
		<-served
	})

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: &Config{H2Flow: &H2FlowConfig{Mode: 1}},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{
			ServerName:           "localhost",
			Fingerprint:          fingerprint,
			PinnedPeerCertSha256: [][]byte{certificateHash[:]},
		},
	}
	port := listener.Addr().(*stdnet.TCPAddr).Port
	client := createHTTPClient(context.Background(), net.TCPDestination(net.LocalHostIP, net.Port(port)), streamSettings, nil).(*DefaultDialerClient)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.ProtoMajor != 2 {
		t.Fatalf("response over HTTP/%d, want HTTP/2", response.ProtoMajor)
	}
	n, err := io.Copy(io.Discard, response.Body)
	if n != size {
		t.Fatalf("read %d of %d bytes: %v", n, size, err)
	}
}
