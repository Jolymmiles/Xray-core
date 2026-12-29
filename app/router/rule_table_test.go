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

// The rules can be replaced while connections are routed (run with -race).
func TestReloadRulesWhileRouting(t *testing.T) {
	first, second := domainRules("a.example", "b.example"), domainRules("b.example", "a.example")
	router := new(Router)
	common.Must(router.Init(t.Context(), first, nil, nil, nil))
	view := session.RoutingContextFromContext(session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("a.example"), 443),
	}, session.Content{}))
	reloaded := make(chan struct{})
	go func() {
		defer close(reloaded)
		for range 5 {
			common.Must(router.ReloadRules(second, false))
			common.Must(router.ReloadRules(first, false))
		}
	}()
	for {
		if tag, _, err := router.PickRouteTag(view); err != nil || tag != "a.example" {
			t.Errorf("a.example was routed to %q, %v", tag, err)
			<-reloaded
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
