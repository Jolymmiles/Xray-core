package router

import (
	"runtime"
	"testing"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// domainRules is a rule for each name, which has the name as its tags.
func domainRules(names ...string) *Config {
	config := new(Config)
	for _, name := range names {
		config.Rule = append(config.Rule, &RoutingRule{
			TargetTag: &RoutingRule_Tag{Tag: name},
			RuleTag:   name,
			Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{
				Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: name},
			}}},
		})
	}
	return config
}

// reloadingContext reloads the rules when a decision that has begun reads the
// domain.
type reloadingContext struct {
	routing.Context
	reload func()
}

func (c *reloadingContext) GetTargetDomain() string {
	if reload := c.reload; reload != nil {
		c.reload = nil
		reload()
	}
	return c.Context.GetTargetDomain()
}

// A connection is routed by the rules before a reload or by those after it,
// not by the domain index of one with the rules of the other (docs/FORK.md).
// Here both give each name its own rule, at another place.
func TestReloadRulesDuringADecision(t *testing.T) {
	for _, strategy := range []Config_DomainStrategy{Config_AsIs, Config_IpIfNonMatch, Config_IpOnDemand} {
		t.Run(strategy.String(), func(t *testing.T) {
			before, after := domainRules("a.example", "b.example", "c.example"), domainRules("c.example", "b.example", "a.example")
			before.DomainStrategy = strategy
			router := new(Router)
			common.Must(router.Init(t.Context(), before, &staticPerformanceDNS{}, nil, nil))
			view := session.RoutingContextFromContext(session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
				Target: net.TCPDestination(net.DomainAddress("a.example"), 443),
			}, session.Content{}))

			tag, ruleTag, err := router.PickRouteTag(&reloadingContext{view, func() { common.Must(router.ReloadRules(after, false)) }})
			if err != nil || tag != "a.example" || ruleTag != tag {
				t.Errorf("PickRouteTag routed a.example to %q by %q, %v", tag, ruleTag, err)
			}
			route, err := router.PickRoute(&reloadingContext{view, func() { common.Must(router.ReloadRules(before, false)) }})
			if err != nil || route.GetOutboundTag() != "a.example" {
				t.Errorf("PickRoute routed a.example to %v, %v", route, err)
			}
		})
	}
}

// reloadingLookupContext reloads the rules when a decision whose first pass
// matched nothing asks whether it may look up the target.
type reloadingLookupContext struct {
	routing.Context
	reload func()
}

func (c *reloadingLookupContext) GetSkipDNSResolve() bool {
	c.reload()
	return c.Context.GetSkipDNSResolve()
}

// The second pass of IPIfNonMatch has the rules of the first.
func TestReloadRulesBeforeTheSecondPass(t *testing.T) {
	ips, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	for name, networks := range map[string][]net.Network{"IP rules": nil, "IP and network rules": {net.Network_TCP}} {
		t.Run(name, func(t *testing.T) {
			config := func(tag string) *Config {
				return &Config{DomainStrategy: Config_IpIfNonMatch, Rule: []*RoutingRule{
					{TargetTag: &RoutingRule_Tag{Tag: tag}, Ip: ips, Networks: networks},
				}}
			}
			router := new(Router)
			common.Must(router.Init(t.Context(), config("before"), &staticPerformanceDNS{ips: []net.IP{{192, 0, 2, 1}}}, nil, nil))
			view := session.RoutingContextFromContext(session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
				Target: net.TCPDestination(net.DomainAddress("x.example"), 443),
			}, session.Content{}))

			reload := func(tag string) routing.Context {
				return &reloadingLookupContext{view, func() { common.Must(router.ReloadRules(config(tag), false)) }}
			}
			if tag, _, err := router.PickRouteTag(reload("after")); err != nil || tag != "before" {
				t.Errorf("PickRouteTag = %q, %v, want the rule before the reload", tag, err)
			}
			if route, err := router.PickRoute(reload("last")); err != nil || route.GetOutboundTag() != "after" {
				t.Errorf("PickRoute = %v, %v, want the rule before the reload", route, err)
			}
		})
	}
}

// The rules can be replaced while connections are routed (run with -race).
func TestReloadRulesWhileRouting(t *testing.T) {
	first, second := domainRules("a.example", "b.example"), domainRules("b.example", "a.example")
	router := new(Router)
	common.Must(router.Init(t.Context(), first, nil, nil, nil))
	view := session.RoutingContextFromContext(session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("a.example"), 443),
	}, session.Content{}))
	routed, reloaded := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(reloaded)
		<-routed
		for range 5 {
			common.Must(router.ReloadRules(second, false))
			common.Must(router.ReloadRules(first, false))
		}
	}()
	for picks := 0; ; picks++ {
		if picks == 1 {
			close(routed)
		}
		if tag, _, err := router.PickRouteTag(view); err != nil || tag != "a.example" {
			t.Errorf("a.example was routed to %q, %v", tag, err)
			if picks > 0 {
				<-reloaded
			}
			return
		}
		select {
		case <-reloaded:
			return
		default:
			runtime.Gosched()
		}
	}
}

// Only a rule of the target's IP is compared with the IPs that the target's
// domain resolves to: the source and the local address of the connection stay
// what they are.
func TestResolvedTargetIsNotTheSourceOrLocalIP(t *testing.T) {
	ips, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	inbound := session.Inbound{
		Source: net.TCPDestination(net.IPAddress([]byte{198, 51, 100, 1}), 12345),
		Local:  net.TCPDestination(net.IPAddress([]byte{198, 51, 100, 2}), 443),
	}
	ctx := session.ContextWithConnection(t.Context(), 1, inbound, session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("x.example"), 443),
	}, session.Content{})
	for name, rule := range map[string]*RoutingRule{
		"source": {SourceIp: ips},
		"local":  {LocalIp: ips},
	} {
		rule.TargetTag = &RoutingRule_Tag{Tag: name}
		for answers, resolved := range map[string][]net.IP{
			"one IP":  {{192, 0, 2, 1}},
			"two IPs": {{192, 0, 2, 2}, {192, 0, 2, 1}},
		} {
			t.Run(name+"/"+answers, func(t *testing.T) {
				router := new(Router)
				common.Must(router.Init(t.Context(), &Config{
					DomainStrategy: Config_IpIfNonMatch,
					Rule:           []*RoutingRule{rule, {TargetTag: &RoutingRule_Tag{Tag: "target"}, Ip: ips}},
				}, &staticPerformanceDNS{ips: resolved}, nil, nil))
				view := session.RoutingContextFromContext(ctx)
				route, err := router.PickRoute(view)
				if err != nil || route.GetOutboundTag() != "target" {
					t.Errorf("PickRoute = %v, %v", route, err)
				}
				if tag, _, err := router.PickRouteTag(view); err != nil || tag != "target" {
					t.Errorf("PickRouteTag = %q, %v, want the rule of the target as PickRoute", tag, err)
				}
			})
		}
	}
}
