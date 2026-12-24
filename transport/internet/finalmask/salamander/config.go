package salamander

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) HeaderConn() {}

func (c *Config) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewSalamanderConnClient(c, conn)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewSalamanderConnServer(c, conn)
}

func (c *GeckoConfig) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewGeckoConnClient(c, conn)
}

func (c *GeckoConfig) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewGeckoConnServer(c, conn)
}

// maxUnfragmentedPacket is the longest packet that a path of 1280 bytes, the least
// of IPv6, takes whole without its headers.
const maxUnfragmentedPacket = 1280 - 40 - 8

// KeepsUDPSocket lets a QUIC server forbid fragmentation; see
// internet.FinalMask.ListenUDPForQUIC.
func (c *Config) KeepsUDPSocket() bool { return true }

// KeepsUDPSocket is false where Gecko may pad a handshake packet to a size that
// needs fragments to arrive.
func (c *GeckoConfig) KeepsUDPSocket() bool { return c.MaxPacketSize <= maxUnfragmentedPacket }

// MaySpliceDatagrams marks Gecko for finalmask.CheckDatagramIntegrity.
func (c *GeckoConfig) MaySpliceDatagrams() {}
