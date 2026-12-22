package router

import (
	"context"
	stdnetip "net/netip"

	dns "github.com/xtls/xray-core/app/dns/types"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// ResolvableContext is an implementation of routing.Context, with domain resolving capability.
type ResolvableContext struct {
	routing.Context
	ctx          context.Context
	dnsClient    dns.Client
	cacheIPs     []net.IP
	targetDomain string
	hasError     bool
}

// GetTargetIPs overrides original routing.Context's implementation.
func (ctx *ResolvableContext) GetTargetIPs() []net.IP {
	if len(ctx.cacheIPs) > 0 {
		return ctx.cacheIPs
	}

	if ctx.hasError {
		return nil
	}

	domain := ctx.targetDomain
	if domain == "" {
		domain = ctx.GetTargetDomain()
	}
	if len(domain) != 0 {
		queryCtx := ctx.queryContext()
		ips, _, err := ctx.dnsClient.LookupIP(queryCtx, domain, dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		})
		if err == nil {
			ctx.cacheIPs = ips
			return ips
		}
		errors.LogInfoInner(queryCtx, err, "resolve ip for ", domain)
	}

	if ips := ctx.Context.GetTargetIPs(); len(ips) != 0 {
		ctx.cacheIPs = ips
		return ips
	}

	ctx.hasError = true
	return nil
}

// GetTargetNetIPAddr exposes the common single-address DNS result without
// converting it back through the legacy Address interface.
func (ctx *ResolvableContext) GetTargetNetIPAddr() (stdnetip.Addr, bool) {
	ips := ctx.GetTargetIPs()
	if len(ips) == 1 {
		address, ok := stdnetip.AddrFromSlice(ips[0])
		return address.Unmap(), ok
	}
	return stdnetip.Addr{}, false
}

// ContextWithDNSClient creates a new routing context with domain resolving capability.
// Resolved domain IPs can be retrieved by GetTargetIPs().
func ContextWithDNSClient(ctx routing.Context, client dns.Client) routing.Context {
	resolved := NewResolvableContext(ctx, client)
	return &resolved
}

// NewResolvableContext returns a reset value suitable for short-lived routing
// decisions whose resolved context does not need to escape the caller.
func NewResolvableContext(ctx routing.Context, client dns.Client) ResolvableContext {
	return ResolvableContext{Context: ctx, dnsClient: client}
}

// Reset prepares a reusable context for another independent routing decision.
func (ctx *ResolvableContext) Reset(base routing.Context, client dns.Client) {
	*ctx = ResolvableContext{Context: base, dnsClient: client}
}

// ResetWithDomain also supplies the already-read target domain so DNS fallback
// does not have to traverse the routing context again. queryCtx bounds the
// lookup when base carries no connection context of its own.
func (ctx *ResolvableContext) ResetWithDomain(queryCtx context.Context, base routing.Context, client dns.Client, domain string) {
	*ctx = ResolvableContext{Context: base, ctx: queryCtx, dnsClient: client, targetDomain: domain}
}

func contextWithDNSClient(base context.Context, ctx routing.Context, client dns.Client) routing.Context {
	return &ResolvableContext{Context: ctx, ctx: base, dnsClient: client}
}

// queryContext returns the context a lookup runs under: the connection's,
// whether the routing view is upstream's session context or the fork's
// connection context, else the one the router gave, else Background.
func (ctx *ResolvableContext) queryContext() context.Context {
	switch base := ctx.Context.(type) {
	case *routing_session.Context:
		if base.Ctx != nil {
			return base.Ctx
		}
	case context.Context:
		return base
	}
	if ctx.ctx != nil {
		return ctx.ctx
	}
	return context.Background()
}
