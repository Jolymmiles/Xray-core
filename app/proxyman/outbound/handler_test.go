package outbound_test

import (
	"context"
	"fmt"
	"io"
	gonet "net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessoutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestInterfaces(t *testing.T) {
	_ = outbound.Handler(new(Handler))
	var _ outbound.Manager = new(Manager)
}

func TestNewHandlerRefusesSMuxWithMultiplex(t *testing.T) {
	const id = "00112233-4455-6677-8899-aabbccddeeff"
	endpoint := func(account *serial.TypedMessage) *protocol.ServerEndpoint {
		return &protocol.ServerEndpoint{
			Address: net.NewIPOrDomain(net.LocalHostIP),
			Port:    443,
			User:    &protocol.User{Account: account},
		}
	}
	multiplex := &vless.Multiplex{MaxInnerConns: 4}
	for name, settings := range map[string]*serial.TypedMessage{
		"VLESS": serial.ToTypedMessage(&vlessoutbound.Config{
			Vnext:     endpoint(serial.ToTypedMessage(&vless.Account{Id: id})),
			Multiplex: multiplex,
		}),
		"VMess": serial.ToTypedMessage(&vmessoutbound.Config{
			Receiver:  endpoint(serial.ToTypedMessage(&vmess.Account{Id: id})),
			Multiplex: multiplex,
		}),
	} {
		t.Run(name, func(t *testing.T) {
			newHandler := func(enabled bool) (outbound.Handler, error) {
				return NewHandler(runtimeContext(t, &policy.Instance{}), &core.OutboundHandlerConfig{
					SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
						SmuxSettings: &proxyman.SmuxConfig{Enabled: enabled, Protocol: "smux"},
					}),
					ProxySettings: settings,
				}, &policy.Instance{}, nil, core.NewOutboundProxy)
			}
			h, err := newHandler(false)
			if err != nil {
				t.Fatalf("disabled smux: %v", err)
			}
			if err := h.Close(); err != nil {
				t.Fatal(err)
			}

			h, err = newHandler(true)
			if h != nil {
				if closeErr := h.Close(); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal("NewHandler accepted settings.multiplex together with smux from protobuf")
			}
			if err == nil || !strings.Contains(err.Error(), "settings.multiplex") || !strings.Contains(err.Error(), "smux") {
				t.Fatalf("error must name both settings: %v", err)
			}
		})
	}
}

func TestDialerProxySession(t *testing.T) {
	v, err := core.New(&core.Config{Outbound: []*core.OutboundHandlerConfig{{
		Tag:           "direct",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	client, server := gonet.Pipe()
	defer server.Close()
	dialed := make(chan context.Context, 1)
	h := v.Outbound.GetHandler("direct").(*Handler)
	h.Transport, err = internet.DialerFromFunc(func(ctx context.Context, _ net.Destination, _ *internet.MemoryStreamConfig) (stat.Connection, error) {
		dialed <- ctx
		return client, nil
	})(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}

	raw := new(net.TCPConn)
	in := &session.Inbound{Tag: "in", Conn: raw, CanSpliceCopy: 1}
	out := &session.Outbound{Name: "http", Target: net.TCPDestination(net.DomainAddress("example.com"), 443)}
	ctx := session.ContextWithOutbound(session.ContextWithInbound(t.Context(), in), out)
	proxyAddr := net.TCPDestination(net.LocalHostIP, 8080)
	conn, err := internet.DialSystem(ctx, proxyAddr, &internet.SocketConfig{DialerProxy: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case child := <-dialed:
		if ob := session.OutboundFromContext(child); ob == nil || ob == out || ob.Name != "freedom" || ob.Tag != "direct" || ob.Target != proxyAddr {
			t.Fatalf("unexpected dialer outbound: %+v", ob)
		}
		if ib := session.InboundFromContext(child); ib == nil || ib.Tag != in.Tag || ib.Conn != nil {
			t.Fatalf("dialer must retain inbound metadata without the raw connection: %+v", ib)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dialer proxy did not dial")
	}
	if in.Conn != raw || in.CanSpliceCopy != 1 || out.Name != "http" || out.Target.Port != 443 {
		t.Fatal("dialer proxy overwrote the parent session")
	}
	if err := server.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(server, "reply"); err != nil {
		t.Fatal(err)
	}
	server.Close()
	if reply, err := io.ReadAll(conn); err != nil || string(reply) != "reply" {
		t.Fatalf("dialer proxy reply = %q, err = %v", reply, err)
	}
}

func TestOutboundWithoutStatCounter(t *testing.T) {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						InboundUplink: true,
					},
				},
			}),
		},
	}

	config.Outbound = []*core.OutboundHandlerConfig{{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	}}
	v, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	h := v.Outbound.GetHandler("tag").(*Handler)
	conn := h.WrapStatConn(nil)
	_, ok := conn.(*stat.CounterConnection)
	if ok {
		t.Errorf("Expected conn to not be CounterConnection")
	}
}

func TestOutboundWithStatCounter(t *testing.T) {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						OutboundUplink:   true,
						OutboundDownlink: true,
					},
				},
			}),
		},
	}

	config.Outbound = []*core.OutboundHandlerConfig{{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	}}
	v, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	h := v.Outbound.GetHandler("tag").(*Handler)
	conn := h.WrapStatConn(nil)
	_, ok := conn.(*stat.CounterConnection)
	if !ok {
		t.Errorf("Expected conn to be CounterConnection")
	}
}

func TestTagsCache(t *testing.T) {
	test_duration := 10 * time.Second
	threads_num := 50
	delay := 10 * time.Millisecond
	tags_prefix := "node"

	tags := sync.Map{}
	counter := atomic.Uint64{}

	instance, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	ctx := context.Background()
	ohm := instance.Outbound

	stopAddRemove := atomic.Bool{}
	wg_add_rm := sync.WaitGroup{}
	addHandlers := func() {
		defer wg_add_rm.Done()
		for !stopAddRemove.Load() {
			time.Sleep(delay)
			idx := counter.Add(1)
			tag := fmt.Sprintf("%s%d", tags_prefix, idx)
			cfg := &core.OutboundHandlerConfig{
				Tag:           tag,
				ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
			}
			if err := core.AddOutboundHandler(instance, cfg); err == nil {
				// t.Log("add handler:", tag)
				tags.Store(tag, nil)
			} else {
				t.Error("failed to create handler:", tag)
			}
		}
	}

	rmHandlers := func() {
		defer wg_add_rm.Done()
		for !stopAddRemove.Load() {
			time.Sleep(delay)
			tags.Range(func(key interface{}, value interface{}) bool {
				if _, ok := tags.LoadAndDelete(key); ok {
					// t.Log("remove handler:", key)
					ohm.RemoveHandler(ctx, key.(string))
					return false
				}
				return true
			})
		}
	}

	selectors := []string{tags_prefix}
	wg_get := sync.WaitGroup{}
	stopGet := atomic.Bool{}
	getTags := func() {
		defer wg_get.Done()
		for !stopGet.Load() {
			time.Sleep(delay)
			_ = ohm.Select(selectors)
			// t.Logf("get tags: %v", tag)
		}
	}

	for i := 0; i < threads_num; i++ {
		wg_add_rm.Add(2)
		go rmHandlers()
		go addHandlers()
		wg_get.Add(1)
		go getTags()
	}

	time.Sleep(test_duration)
	stopAddRemove.Store(true)
	wg_add_rm.Wait()
	stopGet.Store(true)
	wg_get.Wait()
}

type closeCountingHandler struct {
	tag     string
	closed  atomic.Int32
	onClose func()
}

func (h *closeCountingHandler) Start() error { return nil }

func (h *closeCountingHandler) Close() error {
	h.closed.Add(1)
	if h.onClose != nil {
		h.onClose()
	}
	return nil
}

func (h *closeCountingHandler) Tag() string                          { return h.tag }
func (h *closeCountingHandler) Dispatch(context.Context, *buf.Link)  {}
func (h *closeCountingHandler) SenderSettings() *serial.TypedMessage { return nil }
func (h *closeCountingHandler) ProxySettings() *serial.TypedMessage  { return nil }

// HandlerService.RemoveOutbound removes through RemoveHandler; whatever the
// removed handler's Close releases (a WireGuard TUN, a VLESS reverse that
// redials every 2 s) must not outlive the removal.
func TestRemoveHandlerClosesHandler(t *testing.T) {
	ctx := context.Background()
	ohm, err := New(ctx, &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ohm.Start(); err != nil {
		t.Fatal(err)
	}
	kept := &closeCountingHandler{tag: "kept"}
	removed := &closeCountingHandler{tag: "removed"}
	for _, h := range []*closeCountingHandler{kept, removed} {
		if err := ohm.AddHandler(ctx, h); err != nil {
			t.Fatal(err)
		}
	}

	if err := ohm.RemoveHandler(ctx, "removed"); err != nil {
		t.Fatal(err)
	}
	if ohm.GetHandler("removed") != nil {
		t.Fatal("the removed handler is still published")
	}
	if n := removed.closed.Load(); n != 1 {
		t.Fatalf("the removed handler was closed %d times, want 1", n)
	}
	if n := kept.closed.Load(); n != 0 {
		t.Fatalf("removing another tag closed the kept handler %d times", n)
	}

	// Neither removing it again, removing an unknown tag, nor closing the
	// manager closes it again.
	for _, tag := range []string{"removed", "unknown"} {
		if err := ohm.RemoveHandler(ctx, tag); err != nil {
			t.Fatalf("RemoveHandler(%q) = %v, want nil", tag, err)
		}
	}
	if err := ohm.Close(); err != nil {
		t.Fatal(err)
	}
	if n := removed.closed.Load(); n != 1 {
		t.Fatalf("the removed handler was closed %d times in total, want 1", n)
	}
	if n := kept.closed.Load(); n != 1 {
		t.Fatalf("closing the manager closed the kept handler %d times, want 1", n)
	}
}

// A removed handler's Close can be slow (WireGuard tears its device down, a
// VLESS reverse waits for its bridges). It runs after the handler is
// unpublished and without the manager lock, so selecting and adding handlers
// proceed meanwhile.
func TestRemoveHandlerClosesAfterUnpublishingWithoutTheLock(t *testing.T) {
	ctx := context.Background()
	ohm, err := New(ctx, &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	removed := &closeCountingHandler{tag: "removed"}
	if err := ohm.AddHandler(ctx, removed); err != nil {
		t.Fatal(err)
	}
	var published, defaultHandler outbound.Handler
	var selected []string
	var addErr error
	removed.onClose = func() {
		published = ohm.GetHandler("removed")
		defaultHandler = ohm.GetDefaultHandler()
		selected = ohm.Select([]string{"rem"})
		addErr = ohm.AddHandler(ctx, &closeCountingHandler{tag: "added-during-close"})
	}

	done := make(chan error, 1)
	go func() { done <- ohm.RemoveHandler(ctx, "removed") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RemoveHandler did not return: the removed handler's Close waited for the manager lock")
	}

	if n := removed.closed.Load(); n != 1 {
		t.Fatalf("the removed handler was closed %d times, want 1", n)
	}
	if published != nil || defaultHandler != nil {
		t.Fatalf("Close ran while the removed handler was still published: GetHandler=%v, GetDefaultHandler=%v", published, defaultHandler)
	}
	if len(selected) != 0 {
		t.Fatalf("Close ran while Select still returned the removed tag: %v", selected)
	}
	if addErr != nil {
		t.Fatalf("AddHandler during the removed handler's Close: %v", addErr)
	}
	if ohm.GetHandler("added-during-close") == nil {
		t.Fatal("the handler added during Close is not published")
	}
}
