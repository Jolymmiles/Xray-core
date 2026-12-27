package hysteria

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// One listener serves every port of an inbound, and gives all of them back. The
// address of a client is the same on each.
func TestHysteriaListenerServesItsPorts(t *testing.T) {
	if !internet.CanListenPorts {
		t.Skip("one listener for several ports needs Linux")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Header.Get("X-Forwarded-For"))
	}))
	defer site.Close()
	ports := []xnet.Port{xnet.Port(reserveHysteriaUDPPort(t)), xnet.Port(reserveHysteriaUDPPort(t))}
	settings := hysteriaTestSettings(t)
	settings.ProtocolSettings = &Config{Auth: "test", MasqType: "proxy", MasqUrl: site.URL, MasqUrlXForwarded: true}
	users := make(chan string, len(ports))
	ctx := internet.ContextWithListenPorts(context.Background(), ports)
	listener, err := Listen(ctx, xnet.LocalHostIP, ports[0], settings, func(_ context.Context, conn stat.Connection) {
		users <- conn.RemoteAddr().String()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, port := range ports {
		transport := &http3.Transport{TLSClientConfig: &gotls.Config{ServerName: "localhost", InsecureSkipVerify: true, NextProtos: []string{"h3"}}}
		defer transport.Close()
		visitor := &http.Client{Transport: transport, Timeout: 10 * time.Second}
		page, err := visitor.Get(fmt.Sprintf("https://127.0.0.1:%d/", port))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(page.Body)
		page.Body.Close()
		if err != nil || string(body) != "127.0.0.1" {
			t.Errorf("on port %d the site is told of the visitor %q, %v", port, body, err)
		}

		conn, err := newTestDialer(t, settings).dialTCP(context.Background(), xnet.TCPDestination(xnet.DomainAddress("localhost"), port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		select {
		case user := <-users:
			if host, _, err := stdnet.SplitHostPort(user); err != nil || host != "127.0.0.1" {
				t.Errorf("on port %d the user comes from %q, %v", port, user, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the user did not arrive")
		}
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	for _, port := range ports {
		assertHysteriaUDPPortAvailable(t, int(port))
	}
}
