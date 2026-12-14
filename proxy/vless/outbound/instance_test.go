package outbound

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	proxymaninbound "github.com/xtls/xray-core/app/proxyman/inbound"
	proxymanoutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/websocket"
	"google.golang.org/protobuf/proto"
)

// testInstance wires the parts of an Xray instance these tests use. core
// builds them from its proxy and transport tables, which import this package,
// so its tests cannot import core.
type testInstance struct {
	deps       proxy.Dependencies
	outbound   *proxymanoutbound.Manager
	inbound    *proxymaninbound.Manager
	dispatcher *dispatcher.DefaultDispatcher
	started    bool
}

// The transports these tests dial and listen with; core registers them
// otherwise. Set once, as tests run in parallel.
func init() {
	internet.Transports = map[string]internet.Transport{
		"tcp":       {NewConfig: func() interface{} { return new(tcp.Config) }, Dial: tcp.Dial, Listen: tcp.ListenTCP},
		"websocket": {NewConfig: func() interface{} { return new(websocket.Config) }, Dial: websocket.Dial, Listen: websocket.ListenWS},
	}
}

// newTestInstance builds an instance with the given router rules, inbounds
// and outbounds, the first outbound the default. It closes when the test ends.
func newTestInstance(t *testing.T, routing *router.Config, inbounds []*configpb.InboundHandlerConfig, outbounds []*configpb.OutboundHandlerConfig) *testInstance {
	t.Helper()
	ctx := context.Background()
	v := &testInstance{dispatcher: new(dispatcher.DefaultDispatcher)}
	var err error
	if v.outbound, err = proxymanoutbound.New(ctx, &proxyman.OutboundConfig{}); err != nil {
		t.Fatal(err)
	}
	if v.inbound, err = proxymaninbound.New(ctx, &proxyman.InboundConfig{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	var r *router.Router
	if routing != nil {
		r = new(router.Router)
		if err := r.Init(ctx, routing, nil, v.outbound, nil); err != nil {
			t.Fatal(err)
		}
	}
	v.deps = proxy.Dependencies{Policy: &policy.Instance{}, Router: r, Dispatcher: v.dispatcher, Outbound: v.outbound}
	v.dispatcher.Init(v.outbound, r, v.deps.Policy, nil, nil)
	for _, config := range outbounds {
		handler, err := proxymanoutbound.NewHandler(ctx, config, v.deps, createTestOutbound)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.outbound.AddHandler(ctx, handler); err != nil {
			t.Fatal(err)
		}
	}
	for _, config := range inbounds {
		handler, err := proxymaninbound.NewHandler(ctx, config, v.deps, createTestInbound)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.inbound.AddHandler(ctx, handler); err != nil {
			t.Fatal(err)
		}
	}
	return v
}

// Start starts the outbounds, then the inbounds, as core does.
func (v *testInstance) Start() error {
	v.started = true
	if err := v.outbound.Start(); err != nil {
		return err
	}
	return v.inbound.Start()
}

// Close closes the inbounds, then the outbounds.
func (v *testInstance) Close() error {
	return errors.Combine(v.inbound.Close(), v.outbound.Close())
}

// handlerContext is the context core builds a handler of this package in.
func (v *testInstance) handlerContext() context.Context {
	return proxy.ContextWithDependencies(context.Background(), v.deps)
}

func createTestOutbound(ctx context.Context, message *serial.TypedMessage, deps proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
	config, err := message.GetInstance()
	if err != nil {
		return nil, nil, err
	}
	ctx = proxy.ContextWithDependencies(ctx, deps)
	switch c := config.(type) {
	case *Config:
		h, err := New(ctx, c)
		return h, c, err
	case *freedom.Config:
		h, err := freedom.New(ctx, c)
		return h, c, err
	}
	return nil, nil, errors.New("unsupported test outbound ", message.Type)
}

func createTestInbound(ctx context.Context, message *serial.TypedMessage, deps proxy.Dependencies) (proxy.Inbound, proto.Message, error) {
	config, err := message.GetInstance()
	if err != nil {
		return nil, nil, err
	}
	ctx = proxy.ContextWithDependencies(ctx, deps)
	switch c := config.(type) {
	case *vlessinbound.Config:
		h, err := vlessinbound.NewFromConfig(ctx, c)
		return h, c, err
	case *dokodemo.Config:
		h, err := dokodemo.New(ctx, c)
		return h, c, err
	}
	return nil, nil, errors.New("unsupported test inbound ", message.Type)
}
