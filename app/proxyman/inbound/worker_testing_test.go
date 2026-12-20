package inbound

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
)

// testWorker returns a worker of network at address that serves its
// connections with p, outside a running inbound.
func testWorker(network net.Network, address net.Address, p proxy.Inbound, stream *internet.MemoryStreamConfig) *inboundWorker {
	if stream == nil {
		stream = &internet.MemoryStreamConfig{}
	}
	return &inboundWorker{
		gateway: net.Destination{Network: network, Address: address},
		handler: &AlwaysOnInboundHandler{Ctx: context.Background(), StreamSettings: stream, Proxy: p},
	}
}
