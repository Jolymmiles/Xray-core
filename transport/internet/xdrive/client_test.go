package xdrive

import (
	"context"
	gotls "crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common/http2"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/utils"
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

func TestServiceClientChromium(t *testing.T) {
	ct, ctHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	pair, err := gotls.X509KeyPair(ct.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := func(proto string) *gotls.Config {
		return &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{proto}}
	}
	client := func(h1Hosts *sync.Map) *http.Client {
		clientSec := &tls.Config{PinnedPeerCertSha256: [][]byte{ctHash[:]}, NextProtocol: []string{"h2", "http/1.1"}}
		settings := &internet.MemoryStreamConfig{ProtocolSettings: &Config{}, SecurityType: "tls", SecuritySettings: clientSec}
		c := newServiceClient(context.Background(), h1Hosts, settings, 10*time.Second, 4)
		t.Cleanup(func() { c.Transport.(*serviceTransport).Close() })
		return c
	}

	t.Run("h2", func(t *testing.T) {
		ln, err := gotls.Listen("tcp", "127.0.0.1:0", serverTLS("h2"))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		got := make(chan *http2.SettingsFrame, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if _, err := io.ReadFull(c, make([]byte, len(http2.ClientPreface))); err != nil {
				return
			}
			f, _ := http2.NewFramer(nil, c).ReadFrame()
			s, _ := f.(*http2.SettingsFrame)
			got <- s
		}()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost:"+port(ln)+"/", nil)
		go client(new(sync.Map)).Do(req)
		select {
		case s := <-got:
			if s == nil {
				t.Fatal("no SETTINGS")
			}
			if v, _ := s.Value(http2.SettingInitialWindowSize); v != 6291456 {
				t.Errorf("INITIAL_WINDOW_SIZE %d, want 6291456", v)
			}
			if v, _ := s.Value(http2.SettingHeaderTableSize); v != 65536 {
				t.Errorf("HEADER_TABLE_SIZE %d, want 65536", v)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timeout")
		}
	})

	t.Run("http/1.1", func(t *testing.T) {
		ln, err := gotls.Listen("tcp", "127.0.0.1:0", serverTLS("http/1.1"))
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}
		go srv.Serve(ln)
		defer srv.Close()
		h1Hosts := new(sync.Map)
		host := "localhost:" + port(ln)
		resp, err := client(h1Hosts).Get("https://" + host + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 1 || string(body) != "ok" {
			t.Fatalf("%s %q", resp.Proto, body)
		}
		if _, ok := h1Hosts.Load(host); !ok {
			t.Error("the host is not in h1Hosts")
		}
	})
}

func TestChromiumH2Fallback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
	defer srv.Close()
	h1Hosts := new(sync.Map)
	rt := &browserH2{h1: srv.Client().Transport.(*http.Transport), h1Hosts: h1Hosts, h2: &http2.Transport{
		DialTLSContext: func(context.Context, string, string, *gotls.Config) (net.Conn, error) { return nil, errHTTP1 },
	}}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("hello"))
	io.ReadAll(req.Body) // As if a retry of h2 had sent it already.
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello" {
		t.Errorf("the server got %q", body)
	}
	if _, ok := h1Hosts.Load(srv.Listener.Addr().String()); !ok {
		t.Error("the host is not in h1Hosts")
	}
}

func port(ln net.Listener) string {
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}

// Over HTTP/3 the handshake is Chrome's whatever the fingerprint, and so is
// the User-Agent.
func TestServiceClientIsChromeOverH3(t *testing.T) {
	agents := make(chan string, 1)
	server := newH3Server(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { agents <- r.UserAgent() }))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := newServiceClient(ctx, new(sync.Map), server.settings(&tls.Config{Fingerprint: "firefox"}), 5*time.Second, 8)
	resp, err := client.Get("https://www.googleapis.com/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if agent := <-agents; agent != utils.ChromeUA {
		t.Errorf("User-Agent %q inside Chrome's handshake, want %q", agent, utils.ChromeUA)
	}
}
