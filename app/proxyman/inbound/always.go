package inbound

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/singmux"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"google.golang.org/protobuf/proto"
)

func receiverBrutalOptions(config *proxyman.ReceiverConfig) singmux.BrutalOptions {
	if config == nil || config.SmuxSettings == nil || config.SmuxSettings.Brutal == nil {
		return singmux.BrutalOptions{}
	}
	brutal := config.SmuxSettings.Brutal
	return singmux.BrutalOptions{
		Enabled:    brutal.Enabled,
		SendBPS:    brutal.UpBps,
		ReceiveBPS: brutal.DownBps,
	}
}

func receiverH2MuxOptions(config *proxyman.ReceiverConfig) singmux.H2MuxOptions {
	if config == nil || config.SmuxSettings == nil {
		return singmux.H2MuxOptions{}
	}
	return singmux.H2MuxOptions{MaxReadFrameSize: config.SmuxSettings.H2MuxMaxReadFrameSize}
}

type handlerKey struct{}

func ContextWithHandler(ctx context.Context, h *AlwaysOnInboundHandler) context.Context {
	return context.WithValue(ctx, handlerKey{}, h)
}

// FromContext returns the inbound that owns the current session.
func FromContext(ctx context.Context) *AlwaysOnInboundHandler {
	h, _ := ctx.Value(handlerKey{}).(*AlwaysOnInboundHandler)
	return h
}

type AlwaysOnInboundHandler struct {
	Ctx             context.Context
	Tag             string
	Source          net.Destination
	StreamSettings  *internet.MemoryStreamConfig
	SniffingRequest session.SniffingRequest
	Proxy           proxy.Inbound
	UplinkCounter   stats.Counter
	DownlinkCounter stats.Counter

	proxyConfig    proto.Message
	receiverConfig *proxyman.ReceiverConfig
	// dispatcher serves the SMUX carriers of the inbound and passes every
	// other dispatch to the instance dispatcher (docs/FORK.md).
	dispatcher *smuxDispatcher
	brutal     singmux.BrutalOptions
	h2mux      singmux.H2MuxOptions
	mu         sync.Mutex
	workers    []*inboundWorker
	cancel     context.CancelFunc
	closeOnce  func() error
}

// CreateProxy builds an inbound proxy and returns the decoded proxy config.
type CreateProxy func(context.Context, *serial.TypedMessage) (proxy.Inbound, proto.Message, error)

func NewAlwaysOnInboundHandler(ctx context.Context, tag string, receiverConfig *proxyman.ReceiverConfig, settings *serial.TypedMessage, pm *policy.Instance, sm *stats.Instance, dispatcher routing.Dispatcher, create CreateProxy) (*AlwaysOnInboundHandler, error) {
	sniffingRequest, err := proxyman.BuildSniffingRequest(receiverConfig.SniffingSettings)
	if err != nil {
		return nil, err
	}
	src := net.TCPDestination(net.AnyIP, 0)
	if receiverConfig.Listen != nil {
		src.Address = receiverConfig.Listen.AsAddress()
	}
	if receiverConfig.PortList != nil && len(receiverConfig.PortList.Range) > 0 {
		src.Port = net.Port(receiverConfig.PortList.Range[0].From)
	}
	mss, err := internet.ToMemoryStreamConfig(receiverConfig.StreamSettings)
	if err != nil {
		return nil, errors.New("failed to parse stream config").Base(err)
	}
	if config := reality.ConfigFromStreamSettings(mss); config != nil {
		if err := config.CheckServerKeys(); err != nil {
			return nil, err
		}
	}

	if receiverConfig.ReceiveOriginalDestination {
		if mss.SocketSettings == nil {
			mss.SocketSettings = &internet.SocketConfig{}
		}
		if mss.SocketSettings.Tproxy == internet.SocketConfig_Off {
			mss.SocketSettings.Tproxy = internet.SocketConfig_Redirect
		}
		mss.SocketSettings.ReceiveOriginalDestAddress = true
	}

	systemStats := pm.ForSystem().Stats
	uplinkCounter, downlinkCounter, settleCounters := sm.ClaimTrafficCounters("inbound", tag, systemStats.InboundUplink, systemStats.InboundDownlink)
	accepted := false
	defer func() { settleCounters(accepted) }()
	h := &AlwaysOnInboundHandler{
		receiverConfig:  receiverConfig,
		StreamSettings:  mss,
		Source:          src,
		SniffingRequest: sniffingRequest,
		Tag:             tag,
		UplinkCounter:   uplinkCounter,
		DownlinkCounter: downlinkCounter,
		dispatcher:      newSMUXDispatcher(dispatcher),
		brutal:          receiverBrutalOptions(receiverConfig),
		h2mux:           receiverH2MuxOptions(receiverConfig),
	}
	h.Ctx, h.cancel = context.WithCancel(ContextWithHandler(ctx, h))
	p, proxyConfig, err := create(h.Ctx, settings)
	if err != nil {
		h.cancel()
		return nil, err
	}
	h.Proxy = p
	h.proxyConfig = proxyConfig

	nl := p.Network()
	pl := receiverConfig.PortList
	address := receiverConfig.Listen.AsAddress()
	if address == nil {
		address = net.AnyIP
	}

	fail := func(err error) (*AlwaysOnInboundHandler, error) {
		h.cancel()
		_ = common.Close(p)
		return nil, err
	}

	var listenFunc internet.ListenFunc
	if pl == nil && net.HasNetwork(nl, net.Network_UNIX) {
		if !address.Family().IsDomain() || address.Domain() == "localhost" {
			return fail(errors.New("unix socket requires a socket path listen address"))
		}
		listenFunc = internet.Transports[mss.ProtocolName].Listen
		if listenFunc == nil {
			return fail(errors.New(mss.ProtocolName, " listener not registered."))
		}
		h.workers = append(h.workers, &inboundWorker{
			gateway:    net.Destination{Network: net.Network_UNIX, Address: address, Port: 0},
			handler:    h,
			listenFunc: listenFunc,
		})
	}
	if pl != nil {
		if address.Family().IsDomain() {
			if address.Domain() != "localhost" {
				return fail(errors.New("domain address is not allowed for listening: ", address.Domain()))
			}
			address = net.LocalHostIP
		}
		hasTCP := net.HasNetwork(nl, net.Network_TCP)
		hasUDP := net.HasNetwork(nl, net.Network_UDP)
		if hasTCP {
			listenFunc = internet.Transports[mss.ProtocolName].Listen
			if listenFunc == nil {
				return fail(errors.New(mss.ProtocolName, " listener not registered."))
			}
		}
		var joined *inboundWorker // of a transport with one listener for all ports
		ports := map[net.Port]bool{}
		for _, pr := range pl.Range {
			for port := pr.From; port <= pr.To; port++ {
				if hasTCP {
					if port == 0 {
						return fail(errors.New("port 0 is not allowed for listening on TCP"))
					}
					if joined != nil {
						if !ports[net.Port(port)] {
							ports[net.Port(port)] = true
							joined.ports = append(joined.ports, net.Port(port))
						}
						continue
					}
					worker := &inboundWorker{
						gateway:    net.Destination{Network: net.Network_TCP, Address: address, Port: net.Port(port)},
						handler:    h,
						listenFunc: listenFunc,
					}
					h.workers = append(h.workers, worker)
					if internet.CanListenPorts && !hasUDP && internet.Transports[mss.ProtocolName].ListensOnPorts {
						joined = worker
						joined.ports = []net.Port{net.Port(port)}
						ports[net.Port(port)] = true
					}
				}
				if hasUDP {
					h.workers = append(h.workers, &inboundWorker{
						gateway: net.Destination{Network: net.Network_UDP, Address: address, Port: net.Port(port)},
						handler: h,
					})
				}
			}
		}
	}

	h.closeOnce = sync.OnceValue(h.closeResources)
	context.AfterFunc(h.Ctx, func() { _ = h.Close() })
	accepted = true
	return h, nil
}

// Start implements common.Runnable.
func (h *AlwaysOnInboundHandler) Start() error {
	h.mu.Lock()
	err := h.start()
	h.mu.Unlock()
	if err != nil {
		// Release h.mu before Close so closeResources can acquire it without deadlocking.
		return errors.Combine(err, h.Close())
	}
	return nil
}

func (h *AlwaysOnInboundHandler) start() error {
	if err := h.Ctx.Err(); err != nil {
		return err
	}
	// Some inbounds, such as TUN, start their own listeners.
	if run, ok := h.Proxy.(common.Runnable); ok {
		if err := run.Start(); err != nil {
			return errors.New("failed to start proxy").Base(err)
		}
	}
	for _, worker := range h.workers {
		if err := h.Ctx.Err(); err != nil {
			return err
		}
		if err := worker.Start(); err != nil {
			return err
		}
	}
	return h.Ctx.Err()
}

// Close implements common.Closable.
func (h *AlwaysOnInboundHandler) Close() error {
	return h.closeOnce()
}

func (h *AlwaysOnInboundHandler) closeResources() error {
	// Cancel first so an in-flight Start observes h.Ctx.Err() and unwinds before we wait on h.mu.
	h.cancel()

	h.mu.Lock()
	defer h.mu.Unlock()

	var errs []error
	for _, worker := range h.workers {
		errs = append(errs, worker.Close())
	}
	errs = append(errs, common.Close(h.Proxy))
	if h.dispatcher.smux != nil {
		errs = append(errs, h.dispatcher.Close())
	}
	if err := errors.Combine(errs...); err != nil {
		return errors.New("failed to close all resources").Base(err)
	}
	return nil
}

// ReceiverSettings returns the serialized receiver configuration.
func (h *AlwaysOnInboundHandler) ReceiverSettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.receiverConfig)
}

// ProxySettings returns the serialized proxy configuration.
func (h *AlwaysOnInboundHandler) ProxySettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.proxyConfig)
}
