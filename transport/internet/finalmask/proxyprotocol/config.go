package proxyprotocol

import (
	"context"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) WrapConnClient(_ context.Context, conn net.Conn, dest *net.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	version := c.Version
	if version == 0 {
		version = 2
	}
	if version != 1 && version != 2 {
		return nil, errors.New("PROXY protocol version must be 1 or 2")
	}
	source := conn.LocalAddr()
	if dialer != nil && dialer.Source != nil {
		source = dialer.Source
	}
	header := proxyproto.HeaderProxyFromAddrs(byte(version), source, conn.RemoteAddr())
	if _, err := header.WriteTo(conn); err != nil {
		return nil, errors.New("failed to write PROXY protocol header").Base(err)
	}
	return conn, nil
}

// WrapConnServer requires a PROXY header as sockopt acceptProxyProtocol does,
// with the fork's wrapper: upstream's bare proxyproto.Conn reports no accepted
// peer and cannot half-close (docs/FORK.md).
func (c *Config) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return internet.AcceptProxyProtocol(conn), nil
}

// AcceptsProxyProtocol marks the mask for the inbound, which then takes the
// header's source as the connection's peer.
func (c *Config) AcceptsProxyProtocol() bool { return true }
