package router

import (
	"context"
	"testing"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type recordingDNS struct {
	staticPerformanceDNS
	domains []string
	inbound *session.Inbound // of the context of the last lookup
}

func (d *recordingDNS) LookupIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	d.domains = append(d.domains, domain)
	d.inbound = session.InboundFromContext(ctx)
	return d.staticPerformanceDNS.LookupIP(ctx, domain, option)
}

// The outbound writes the address that it dials into the target of the
// connection (targetStrategy) once the connection is routed. A script that
// kept the context of the connection still sees the target it was routed by
// (docs/FORK.md).
func TestRouterScriptKeepsTheTargetOfItsConnection(t *testing.T) {
	const script = `
local kept
function HandleRoute(ctx)
	kept = kept or ctx
	local ips = kept:GetTargetIPs()
	return ips and tostring(ips[1]) or "none"
end`
	dialed := net.IPAddress([]byte{203, 0, 113, 1})
	resolver := &recordingDNS{staticPerformanceDNS: staticPerformanceDNS{ips: []net.IP{{192, 0, 2, 2}}}}
	for _, test := range []struct {
		name   string
		target net.Address
		view   func(routing.Context) routing.Context
		want   string
	}{
		{"domain", net.DomainAddress("x.example"), nil, "none"},
		{"IP", net.IPAddress([]byte{192, 0, 2, 1}), nil, "192.0.2.1"},
		{"domain with a resolver", net.DomainAddress("x.example"), func(view routing.Context) routing.Context {
			return ContextWithDNSClient(view, resolver)
		}, "192.0.2.2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := startLuaRouter(t, script, nil, nil)
			ctx := session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
				Target: net.TCPDestination(test.target, 443),
			}, session.Content{})
			view := session.RoutingContextFromContext(ctx)
			if test.view != nil {
				view = test.view(view)
			}
			for _, moment := range []string{"in its decision", "once the outbound dialed"} {
				if tag, _, err := router.PickRouteTag(view); err != nil || tag != test.want {
					t.Errorf("%s: the kept context has the target %q, %v, want %q", moment, tag, err, test.want)
				}
				session.OutboundsFromContext(ctx)[0].Target.Address = dialed
			}
		})
	}
}

// A lookup that a script leaves for later is one of the domain that the
// connection was routed by, with the context of the connection.
func TestRouterScriptResolvesTheTargetOfItsConnectionLater(t *testing.T) {
	router := startLuaRouter(t, `
local kept
function HandleRoute(ctx)
	if not kept then
		kept = ctx
		return "first"
	end
	return tostring(kept:GetTargetIPs()[1])
end`, nil, nil)
	resolver := &recordingDNS{staticPerformanceDNS: staticPerformanceDNS{ips: []net.IP{{192, 0, 2, 2}}}}
	ctx := session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("x.example"), 443),
	}, session.Content{})
	view := ContextWithDNSClient(session.RoutingContextFromContext(ctx), resolver)
	if tag, _, err := router.PickRouteTag(view); err != nil || tag != "first" || len(resolver.domains) != 0 {
		t.Fatalf("the first decision is %q, %v after lookups of %v, want none", tag, err, resolver.domains)
	}
	session.OutboundsFromContext(ctx)[0].Target.Address = net.IPAddress([]byte{203, 0, 113, 1})
	tag, _, err := router.PickRouteTag(view)
	if err != nil || tag != "192.0.2.2" || len(resolver.domains) != 1 || resolver.domains[0] != "x.example" {
		t.Errorf("the kept context has the target %q, %v after lookups of %v, want 192.0.2.2 of x.example", tag, err, resolver.domains)
	}
	if resolver.inbound != session.InboundFromContext(ctx) {
		t.Error("the lookup does not have the context of the connection")
	}
}

// reloadingSelector reloads the balancers when a decision selects outbounds.
type reloadingSelector struct {
	luaRouteOutboundManager
	reload func()
}

func (m *reloadingSelector) Select(selectors []string) []string {
	if reload := m.reload; reload != nil {
		m.reload = nil
		reload()
	}
	return selectors
}

func balancerConfig(outbound string) *Config {
	return &Config{BalancingRule: []*BalancingRule{{Tag: "balancer", OutboundSelector: []string{outbound}}}}
}

// All picks of one decision of a script are of the same balancers, as those
// of JSON rules are; the next decision has the new ones.
func TestRouterScriptPicksFromOneSetOfBalancers(t *testing.T) {
	config := balancerConfig("before")
	config.Script = writeRouteScript(t, `
local router = require("xray.router")
function HandleRoute(ctx)
	return router.PickOutbound("balancer") .. " " .. router.PickOutbound("balancer")
end`)
	selector := new(reloadingSelector)
	router := new(Router)
	common.Must(router.Init(t.Context(), config, nil, selector, nil))
	common.Must(router.Start())
	t.Cleanup(func() { common.Must(router.Close()) })
	selector.reload = func() { common.Must(router.ReloadRules(balancerConfig("after"), false)) }
	for _, want := range []string{"before before", "after after"} {
		if tag, _, err := router.PickRouteTag(newLuaRouteTestContext()); err != nil || tag != want {
			t.Errorf("the script picked %q, %v, want %q", tag, err, want)
		}
	}
}
