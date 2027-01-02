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
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// reserveUDPPorts returns ports that were free just now, each another one.
func reserveUDPPorts(t *testing.T, count int) []xnet.Port {
	t.Helper()
	var ports []xnet.Port
	for range count {
		conn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ports = append(ports, xnet.Port(conn.LocalAddr().(*stdnet.UDPAddr).Port))
	}
	return ports
}

// One listener serves every port of an inbound, and gives all of them back. The
// address of a client is the same on each, and the local one has the port the
// client uses.
func TestHysteriaListenerServesItsPorts(t *testing.T) {
	if !internet.CanListenPorts {
		t.Skip("one listener for several ports needs Linux")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Header.Get("X-Forwarded-For"))
	}))
	defer site.Close()
	ports := reserveUDPPorts(t, 2)
	settings := hysteriaTestSettings(t)
	settings.ProtocolSettings = &Config{Auth: "test", MasqType: "proxy", MasqUrl: site.URL, MasqUrlXForwarded: true}
	validator := account.NewValidator(context.Background())
	if err := validator.Add(&protocol.MemoryUser{Account: &account.MemoryAccount{Auth: "test"}}); err != nil {
		t.Fatal(err)
	}
	type user struct{ local, remote string }
	users := make(chan user, 2*len(ports))
	ctx := internet.ContextWithListenPorts(ContextWithValidator(context.Background(), validator), ports)
	listener, err := Listen(ctx, xnet.LocalHostIP, ports[0], settings, func(_ context.Context, conn stat.Connection) {
		users <- user{conn.LocalAddr().String(), conn.RemoteAddr().String()}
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

		dialer := newTestDialer(t, settings)
		for network, dial := range map[string]func(context.Context, xnet.Destination) (stat.Connection, error){"TCP": dialer.dialTCP, "UDP": dialer.dialUDP} {
			conn, err := dial(context.Background(), xnet.TCPDestination(xnet.DomainAddress("localhost"), port))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write([]byte("\x00\x00\x00\x00x")); err != nil {
				t.Fatal(err)
			}
			want := user{fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("127.0.0.1:%d", conn.LocalAddr().(*stdnet.UDPAddr).Port)}
			select {
			case got := <-users:
				if got != want {
					t.Errorf("%s on port %d: the user is %+v, want %+v", network, port, got, want)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s on port %d: the user did not arrive", network, port)
			}
		}
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	for _, port := range ports {
		assertHysteriaUDPPortAvailable(t, int(port))
	}
}
