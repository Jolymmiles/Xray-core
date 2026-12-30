package turn

import (
	"context"
	"net"
	"slices"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, _ xnet.PacketConn, dest *xnet.Destination, dialer *internet.MaskDialer) (xnet.PacketConn, error) {
	if c == nil {
		return nil, errors.New("turn: missing config")
	}
	ctx, cancel := xctx.ContextWithParents(ctx, dialer.Owner())
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	peer, err := c.resolvePeer(ctx, dest, dialer)
	if err != nil {
		return nil, err
	}
	a, err := acquire(ctx, c, isIPv6(peer.IP), dialer)
	if err != nil {
		return nil, err
	}
	conn := a.newConn(peer)
	conn.port = int(dest.Port)
	return conn, nil
}

func isIPv6(ip net.IP) bool { return ip.To4() == nil }

func (c *Config) WrapPacketConnServer(context.Context, xnet.PacketConn) (xnet.PacketConn, error) {
	return nil, errors.New("turn: client only")
}

func (c *Config) resolvePeer(ctx context.Context, dest *xnet.Destination, dialer *internet.MaskDialer) (*net.UDPAddr, error) {
	if dest == nil || !dest.IsValid() || dest.Port == 0 {
		return nil, errors.New("turn: invalid destination")
	}
	if dest.Address.Family().IsIP() {
		return &net.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)}, nil
	}
	domain := dest.Address.Domain()
	if dialer == nil || dialer.LookupIP == nil && dialer.DialUDP == nil {
		return nil, errors.New("turn: no dialer to resolve ", domain)
	}
	if dialer.LookupIP == nil {
		// The dialer resolves it as for a connection without the mask.
		pc, addr, err := dialer.DialUDP(ctx, *dest)
		if err != nil {
			return nil, errors.New("turn: resolve ", domain).Base(err)
		}
		if pc != nil {
			_ = pc.Close()
		}
		if ua, ok := addr.(*net.UDPAddr); ok && ua != nil && ua.IP != nil && !ua.IP.IsUnspecified() {
			return &net.UDPAddr{IP: ua.IP, Port: ua.Port}, nil
		}
		return nil, errors.New("turn: no address for ", domain)
	}
	// A DNS server behind this very outbound cannot answer: the query waits for
	// the outbound, which waits for the answer.
	lookupCtx, cancel := context.WithTimeout(ctx, max(c.dialTimeout(), lookupTimeout))
	defer cancel()
	ips, err := dialer.LookupIP(lookupCtx, domain)
	if err != nil {
		return nil, errors.New("turn: resolve ", domain, ` (if the DNS servers are behind this outbound, add it to "hosts" of "dns")`).Base(err)
	}
	if len(ips) == 0 {
		return nil, errors.New("turn: no address for ", domain)
	}
	// Not every TURN server has IPv6 relays.
	i := max(0, slices.IndexFunc(ips, func(ip net.IP) bool { return !isIPv6(ip) }))
	return &net.UDPAddr{IP: ips[i], Port: int(dest.Port)}, nil
}
