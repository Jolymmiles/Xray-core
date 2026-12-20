package xdns

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// HandleDial marks XDNS as a mask that reaches the network only through its
// own resolvers, so FinalMask does not open a base socket for it.
func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewClient(ctx, c, dialer)
}

// PreserveServerPacketReads lets the DNS server apply its own message read limit.
func (*Config) PreserveServerPacketReads() {}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewServer(c, conn)
}
