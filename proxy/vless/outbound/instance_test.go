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
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"github.com/xtls/xray-core/transport/internet/websocket"
	"google.golang.org/protobuf/proto"
)

// testInstance wires the parts of an Xray instance these tests use, in the
// order core/xray.go wires them. core builds them from its proxy and
// transport tables, which import this package, so its tests cannot import
// core.
type testInstance struct {
	rt         *runtime.Instance
	outbound   *proxymanoutbound.Manager
	inbound    *proxymaninbound.Manager
	dispatcher *dispatcher.DefaultDispatcher
	started    bool
}

// The transports these tests dial and listen with; core registers them
// otherwise. Set once, as tests run in parallel.
func init() {
	internet.Transports = map[string]internet.Transport{
		"raw":       {NewConfig: func() interface{} { return new(raw.Config) }, NewDialer: internet.DialerFromFunc(raw.Dial), Listen: raw.ListenTCP},
		"websocket": {NewConfig: func() interface{} { return new(websocket.Config) }, NewDialer: internet.DialerFromFunc(websocket.Dial), Listen: websocket.ListenWS},
	}
}

// newTestInstance builds an instance with the given router rules, inbounds
// and outbounds, the first outbound the default. It closes when the test ends.
func newTestInstance(t *testing.T, routing *router.Config, inbounds []*configpb.InboundHandlerConfig, outbounds []*configpb.OutboundHandlerConfig) *testInstance {
	t.Helper()
	rt := runtime.NewInstance(context.Background())
	ctx := rt.Ctx
	v := &testInstance{rt: rt, dispatcher: new(dispatcher.DefaultDispatcher)}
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
	rt.Policy = &policy.Instance{}
	rt.Router = r
	rt.Outbound = v.outbound
	rt.Inbound = v.inbound
	rt.Dispatcher = v.dispatcher
	v.dispatcher.Init(v.outbound, r, rt.Policy, nil, nil)
	for _, config := range outbounds {
		handler, err := proxymanoutbound.NewHandler(ctx, config, rt.Policy, nil, createTestOutbound)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.outbound.AddHandler(ctx, handler); err != nil {
			t.Fatal(err)
		}
	}
	for _, config := range inbounds {
		handler, err := proxymaninbound.NewHandler(ctx, config, rt.Policy, nil, v.dispatcher, createTestInbound)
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

// handlerContext is the context an outbound handler of this instance builds
// its proxy in, with streamSettings, or none, as the handler's.
func (v *testInstance) handlerContext(streamSettings *internet.MemoryStreamConfig) context.Context {
	return proxymanoutbound.ContextWithHandler(v.rt.Ctx, &proxymanoutbound.Handler{
		Ctx:            v.rt.Ctx,
		StreamSettings: streamSettings,
	})
}

func createTestOutbound(ctx context.Context, message *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
	config, err := message.GetInstance()
	if err != nil {
		return nil, nil, err
	}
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

func createTestInbound(ctx context.Context, message *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
	config, err := message.GetInstance()
	if err != nil {
		return nil, nil, err
	}
	switch c := config.(type) {
	case *vlessinbound.Config:
		h, err := vlessinbound.New(ctx, c)
		return h, c, err
	case *dokodemo.Config:
		h, err := dokodemo.New(ctx, c)
		return h, c, err
	}
	return nil, nil, errors.New("unsupported test inbound ", message.Type)
}
