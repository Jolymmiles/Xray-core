package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

// newHTTPHandler builds the outbound handler of an HTTP proxy client, as a
// configuration does, with dialer as its transport.
func newHTTPHandler(t *testing.T, dialer internet.Dialer) *proxyman.Handler {
	t.Helper()
	saved := internet.Transports
	internet.Transports = map[string]internet.Transport{"raw": {
		NewConfig: func() interface{} { return new(struct{}) },
		NewDialer: func(context.Context, *internet.MemoryStreamConfig) (internet.Dialer, error) { return dialer, nil },
	}}
	t.Cleanup(func() { internet.Transports = saved })
	instance := runtime.NewInstance(context.Background())
	instance.Policy = &policy.Instance{}
	t.Cleanup(func() { _ = instance.Close() })
	config := &ClientConfig{Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: 3128}}
	handler, err := proxyman.NewHandler(instance.Ctx, &configpb.OutboundHandlerConfig{ProxySettings: serial.ToTypedMessage(config)}, instance.Policy, nil,
		func(ctx context.Context, _ *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
			client, err := NewClient(ctx, config)
			return client, config, err
		})
	if err != nil {
		t.Fatal(err)
	}
	return handler.(*proxyman.Handler)
}

// Closing the outbound handler ends a dial whose CONNECT the proxy holds:
// the handler cancels the context of every dispatch before it closes the
// client, and each step of the dial follows that context.
func TestHTTPHandlerCloseEndsAPendingConnect(t *testing.T) {
	for _, protocols := range [][]string{{"http/1.1"}, {"h2"}} {
		t.Run(protocols[0], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			entered := make(chan struct{}, 1)
			proxyServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-r.Context().Done():
				case <-ctx.Done():
				}
			}))
			proxyServer.EnableHTTP2 = protocols[0] == "h2"
			proxyServer.StartTLS()
			defer proxyServer.Close()
			defer proxyServer.CloseClientConnections()
			dialer := &recordingProxyDialer{address: proxyServer.Listener.Addr().String(), protocols: protocols}
			defer dialer.closeAll()
			handler := newHTTPHandler(t, dialer)
			defer handler.Close()

			upReader, upWriter := pipe.New()
			downReader, downWriter := pipe.New()
			defer upWriter.Close()
			defer downReader.Interrupt()
			if err := upWriter.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("xyz"))}); err != nil {
				t.Fatal(err)
			}
			dispatched := make(chan struct{})
			go func() {
				defer close(dispatched)
				target := net.TCPDestination(net.DomainAddress("example.com"), 443)
				handler.Dispatch(session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}}), &buf.Link{Reader: upReader, Writer: downWriter})
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("the CONNECT never reached the proxy")
			}
			if err := handler.Close(); err != nil {
				t.Fatal(err)
			}
			wait := time.NewTimer(5 * time.Second)
			defer wait.Stop()
			select {
			case <-dispatched:
			case <-wait.C:
				t.Fatal("closing the handler left the pending CONNECT waiting")
			}
			for _, socket := range dialer.dialed() {
				select {
				case <-socket.closed:
				default:
					t.Fatal("the socket of the ended dial stayed open")
				}
			}
		})
	}
}
