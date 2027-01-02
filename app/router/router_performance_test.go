package router

import (
	"context"
	"fmt"
	stdnetip "net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

var (
	routeBenchmarkSink     *Route
	routeTagBenchmarkSink  string
	ipMatcherBenchmarkSink bool
)

// sessionContext is the context of a connection as the dispatcher gives it.
func sessionContext(inbound *session.Inbound, outbound *session.Outbound) context.Context {
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{outbound})
	if inbound != nil {
		ctx = session.ContextWithInbound(ctx, inbound)
	}
	return ctx
}

type staticPerformanceDNS struct {
	ips     []net.IP
	lookups atomic.Int32
}

func (*staticPerformanceDNS) Start() error { return nil }
func (*staticPerformanceDNS) Close() error { return nil }
func (d *staticPerformanceDNS) LookupIP(context.Context, string, dns.IPOption) ([]net.IP, uint32, error) {
	d.lookups.Add(1)
	return d.ips, 300, nil
}

func benchmarkStaticRouter(tb testing.TB) (*Router, context.Context) {
	tb.Helper()
	router := new(Router)
	err := router.Init(context.Background(), &Config{
		Rule: []*RoutingRule{{
			TargetTag: &RoutingRule_Tag{Tag: "DIRECT"},
			Networks:  []net.Network{net.Network_TCP},
			RuleTag:   "tcp-direct",
		}},
	}, nil, nil, nil)
	if err != nil {
		tb.Fatal(err)
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 443),
	}})
	return router, ctx
}

func BenchmarkPickRouteStaticTag(b *testing.B) {
	router, session := benchmarkStaticRouter(b)
	ctx := ContextFromSession(session)
	b.ReportAllocs()
	for b.Loop() {
		route, err := router.PickRoute(ctx)
		if err != nil {
			b.Fatal(err)
		}
		routeBenchmarkSink = route
	}
}

func BenchmarkPickRouteTagStaticTag(b *testing.B) {
	router, ctx := benchmarkStaticRouter(b)
	b.ReportAllocs()
	for b.Loop() {
		outboundTag, ruleTag, err := router.PickRouteTag(ctx)
		if err != nil {
			b.Fatal(err)
		}
		routeTagBenchmarkSink = outboundTag
		routeTagBenchmarkSink = ruleTag
	}
}

func BenchmarkPickRouteTagFromSessionContextLegacy(b *testing.B) {
	router, _ := benchmarkStaticRouter(b)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 443),
	}})
	b.ReportAllocs()
	for b.Loop() {
		outboundTag, ruleTag, err := router.PickRouteTag(ctx)
		if err != nil {
			b.Fatal(err)
		}
		routeTagBenchmarkSink = outboundTag
		routeTagBenchmarkSink = ruleTag
	}
}

func BenchmarkPickRouteTagFromConnectionContext(b *testing.B) {
	router, _ := benchmarkStaticRouter(b)
	ctx := session.ContextWithConnection(
		context.Background(),
		42,
		session.Inbound{Tag: "vless-in"},
		session.Outbound{Target: net.TCPDestination(net.DomainAddress("example.com"), 443)},
		session.Content{},
	)
	ctx = context.WithValue(ctx, struct{ name string }{"protocol-wrapper"}, true)
	b.ReportAllocs()
	for b.Loop() {
		outboundTag, ruleTag, err := router.PickRouteTag(ctx)
		if err != nil {
			b.Fatal(err)
		}
		routeTagBenchmarkSink = outboundTag
		routeTagBenchmarkSink = ruleTag
	}
}

func BenchmarkPickRouteTagIPIfNonMatch(b *testing.B) {
	rules := make([]*RoutingRule, 0, 9)
	for index := range 8 {
		domainRules, err := geodata.ParseDomainRules([]string{
			"miss-" + string(rune('a'+index)) + ".example",
		}, geodata.Domain_Domain)
		if err != nil {
			b.Fatal(err)
		}
		rules = append(rules, &RoutingRule{
			TargetTag: &RoutingRule_Tag{Tag: "DOMAIN-MISS"},
			Domain:    domainRules,
		})
	}
	ipRules, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		b.Fatal(err)
	}
	rules = append(rules, &RoutingRule{
		TargetTag: &RoutingRule_Tag{Tag: "DIRECT"},
		Ip:        ipRules,
	})

	router := new(Router)
	err = router.Init(context.Background(), &Config{
		DomainStrategy: Config_IpIfNonMatch,
		Rule:           rules,
	}, &staticPerformanceDNS{ips: []net.IP{{192, 0, 2, 1}}}, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 443),
	}})

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		outboundTag, ruleTag, err := router.PickRouteTag(ctx)
		if err != nil {
			b.Fatal(err)
		}
		routeTagBenchmarkSink = outboundTag
		routeTagBenchmarkSink = ruleTag
	}
}

func TestPickRouteTagIPIfNonMatchAllocationBudget(t *testing.T) {
	domainRules, err := geodata.ParseDomainRules([]string{"miss.example", "other.example"}, geodata.Domain_Domain)
	if err != nil {
		t.Fatal(err)
	}
	ipRules, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	router := new(Router)
	if err := router.Init(context.Background(), &Config{
		DomainStrategy: Config_IpIfNonMatch,
		Rule: []*RoutingRule{
			{TargetTag: &RoutingRule_Tag{Tag: "MISS"}, Domain: domainRules[:1]},
			{TargetTag: &RoutingRule_Tag{Tag: "MISS"}, Domain: domainRules[1:]},
			{TargetTag: &RoutingRule_Tag{Tag: "DIRECT"}, Ip: ipRules},
		},
	}, &staticPerformanceDNS{ips: []net.IP{{192, 0, 2, 1}}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	ctx := sessionContext(nil, &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 443),
	})
	allocations := testing.AllocsPerRun(1000, func() {
		if _, _, err := router.PickRouteTag(ctx); err != nil {
			t.Fatal(err)
		}
	})
	if allocations != 0 {
		t.Fatalf("PickRouteTag IPIfNonMatch allocations = %.0f, want 0", allocations)
	}
}

func TestResolvedTargetHasADirectIPOnlyWhenItIsOne(t *testing.T) {
	ctx := ContextFromSession(sessionContext(nil, &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 443),
	}))
	for _, test := range []struct {
		name string
		ips  []net.IP
		want bool
	}{
		{"none", nil, false},
		{"single", []net.IP{{192, 0, 2, 1}}, true},
		{"single, mapped", []net.IP{net.ParseIP("192.0.2.1")}, true},
		{"multiple", []net.IP{{192, 0, 2, 1}, {192, 0, 2, 2}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &staticPerformanceDNS{ips: test.ips}
			resolved := ContextWithDNSClient(ctx, client)
			ip, got := resolved.directIP(MatcherAsType_Target)
			if got != test.want || got && ip.String() != "192.0.2.1" {
				t.Fatalf("direct IP = %v, %t, want one: %t", ip, got, test.want)
			}
			resolved.GetTargetIPs()
			if lookups := client.lookups.Load(); lookups != 1 {
				t.Fatalf("the target was looked up %d times, want once", lookups)
			}
		})
	}
}

// The direct IP of an endpoint is the one its slice holds, or none.
func TestDirectIPIsTheOneOfTheEndpoint(t *testing.T) {
	ip := net.IPAddress([]byte{192, 0, 2, 1})
	for _, test := range []struct {
		name     string
		endpoint net.Destination
	}{
		{"IPv4", net.TCPDestination(ip, 443)},
		{"IPv6", net.UDPDestination(net.ParseAddress("2001:db8::1"), 443)},
		{"domain", net.TCPDestination(net.DomainAddress("example.com"), 443)},
		{"no network", net.Destination{Address: ip, Port: 443}},
		{"empty", net.Destination{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := ContextFromSession(sessionContext(
				&session.Inbound{Source: test.endpoint, Local: test.endpoint}, &session.Outbound{Target: test.endpoint}))
			for asType, ips := range map[MatcherAsType][]net.IP{
				MatcherAsType_Source: ctx.GetSourceIPs(),
				MatcherAsType_Local:  ctx.GetLocalIPs(),
				MatcherAsType_Target: ctx.GetTargetIPs(),
			} {
				got, ok := ctx.directIP(asType)
				if ok != (len(ips) == 1) || ok && got.String() != ips[0].String() {
					t.Errorf("endpoint %d: direct IP = %v, %t, want %v", asType, got, ok, ips)
				}
			}
		})
	}
	probe := &Context{IPs: &IPs{Source: []net.IP{{192, 0, 2, 1}}}}
	if got, ok := probe.directIP(MatcherAsType_Source); ok {
		t.Errorf("a probe without a session has the direct IP %v", got)
	}
}

func TestPickRouteTagIPIfNonMatchMatchesAnyResolvedIP(t *testing.T) {
	ipRules, err := geodata.ParseIPRules([]string{"192.0.2.2/32"})
	if err != nil {
		t.Fatal(err)
	}
	router := new(Router)
	if err := router.Init(context.Background(), &Config{
		DomainStrategy: Config_IpIfNonMatch,
		Rule: []*RoutingRule{{
			TargetTag: &RoutingRule_Tag{Tag: "DIRECT"},
			Ip:        ipRules,
		}},
	}, &staticPerformanceDNS{ips: []net.IP{{192, 0, 2, 1}, {192, 0, 2, 2}}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	ctx := sessionContext(nil, &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 443),
	})
	tag, _, err := router.PickRouteTag(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tag != "DIRECT" {
		t.Fatalf("outbound tag = %q, want DIRECT", tag)
	}
}

func TestIPIfNonMatchPreservesAvailableTargetIPRuleOrder(t *testing.T) {
	ipRules, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	domainRule := func(tag, domain string) *RoutingRule {
		return &RoutingRule{
			TargetTag: &RoutingRule_Tag{Tag: tag},
			Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{
				Type: geodata.Domain_Domain, Value: domain,
			}}}},
		}
	}
	router := new(Router)
	if err := router.Init(context.Background(), &Config{
		DomainStrategy: Config_IpIfNonMatch,
		Rule: []*RoutingRule{
			{TargetTag: &RoutingRule_Tag{Tag: "IP-FIRST"}, Ip: ipRules},
			domainRule("DOMAIN", "match.example"),
			domainRule("OTHER", "other.example"),
		},
	}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	ctx := sessionContext(nil, &session.Outbound{
		Target:      net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 443),
		RouteTarget: net.TCPDestination(net.DomainAddress("www.match.example"), 443),
	})
	tag, _, err := router.PickRouteTag(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tag != "IP-FIRST" {
		t.Fatalf("outbound tag = %q, want IP-FIRST", tag)
	}
}

func BenchmarkPickRouteTagDomainRules(b *testing.B) {
	benchmarkPickRouteTagDomainRules(b, "www.domainh.example")
}

func BenchmarkPickRouteTagDomainRulesFirst(b *testing.B) {
	benchmarkPickRouteTagDomainRules(b, "www.domaina.example")
}

func benchmarkPickRouteTagDomainRules(b *testing.B, target string) {
	rules := make([]*RoutingRule, 0, 8)
	for index := range 8 {
		rules = append(rules, &RoutingRule{
			TargetTag: &RoutingRule_Tag{Tag: "OUT"},
			Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{
				Type: geodata.Domain_Domain, Value: "domain" + string(rune('a'+index)) + ".example",
			}}}},
		})
	}
	router := new(Router)
	if err := router.Init(context.Background(), &Config{Rule: rules, DomainStrategy: Config_IpIfNonMatch}, nil, nil, nil); err != nil {
		b.Fatal(err)
	}
	ctx := session.ContextWithConnection(
		context.Background(), 42, session.Inbound{Tag: "vless-in"},
		session.Outbound{Target: net.TCPDestination(net.DomainAddress(target), 443)},
		session.Content{},
	)
	b.ReportAllocs()
	for b.Loop() {
		outboundTag, _, err := router.PickRouteTag(ctx)
		if err != nil {
			b.Fatal(err)
		}
		routeTagBenchmarkSink = outboundTag
	}
}

func TestDomainOnlyRulesNormalizeTheDomain(t *testing.T) {
	rules := []*RoutingRule{
		{
			TargetTag: &RoutingRule_Tag{Tag: "FIRST"},
			Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{
				Type: geodata.Domain_Domain, Value: "first.example",
			}}}},
		},
		{
			TargetTag: &RoutingRule_Tag{Tag: "SECOND"},
			Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{
				Type: geodata.Domain_Domain, Value: "second.example",
			}}}},
		},
	}
	router := new(Router)
	if err := router.Init(context.Background(), &Config{Rule: rules}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	ctx := sessionContext(nil, &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("WWW.SECOND.EXAMPLE"), 443),
	})
	outboundTag, _, err := router.PickRouteTag(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if outboundTag != "SECOND" {
		t.Fatalf("outbound tag = %q, want SECOND", outboundTag)
	}
}

func TestNormalizeRoutingDomain(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"example.com", "example.com"},
		{"WWW.EXAMPLE.COM", "www.example.com"},
		{"BÜCHER.EXAMPLE", "bücher.example"},
		{"", ""},
	} {
		if got := normalizeRoutingDomain(test.input); got != test.want {
			t.Fatalf("normalizeRoutingDomain(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestAggregateDomainRulesPreserveMixedRuleOrder(t *testing.T) {
	domainRule := func(tag, domain string) *RoutingRule {
		return &RoutingRule{
			TargetTag: &RoutingRule_Tag{Tag: tag},
			Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{
				Type: geodata.Domain_Domain, Value: domain,
			}}}},
		}
	}
	inboundRule := &RoutingRule{
		TargetTag:  &RoutingRule_Tag{Tag: "INBOUND"},
		InboundTag: []string{"vless-in"},
	}
	ctx := sessionContext(&session.Inbound{Tag: "vless-in"},
		&session.Outbound{Target: net.TCPDestination(net.DomainAddress("www.match.example"), 443)})

	for _, test := range []struct {
		name  string
		rules []*RoutingRule
		want  string
	}{
		{name: "non-domain first", rules: []*RoutingRule{inboundRule, domainRule("DOMAIN", "match.example"), domainRule("OTHER", "other.example")}, want: "INBOUND"},
		{name: "domain first", rules: []*RoutingRule{domainRule("DOMAIN", "match.example"), inboundRule, domainRule("OTHER", "other.example")}, want: "DOMAIN"},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := new(Router)
			if err := router.Init(context.Background(), &Config{Rule: test.rules}, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			outboundTag, _, err := router.PickRouteTag(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if outboundTag != test.want {
				t.Fatalf("outbound tag = %q, want %q", outboundTag, test.want)
			}
		})
	}
}

func BenchmarkTargetIPMatcherDirectIP(b *testing.B) {
	rules, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		b.Fatal(err)
	}
	matcher, err := NewIPMatcher(rules, MatcherAsType_Target)
	if err != nil {
		b.Fatal(err)
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 443),
	}})
	routingContext := ContextFromSession(ctx)

	b.ReportAllocs()
	for b.Loop() {
		ipMatcherBenchmarkSink = matcher.Apply(routingContext)
	}
}

func BenchmarkTargetIPMatcherDirectIPManyCIDRs(b *testing.B) {
	rawRules := make([]string, 64)
	for index := range rawRules {
		rawRules[index] = fmt.Sprintf("192.0.2.%d/32", index)
	}
	rules, err := geodata.ParseIPRules(rawRules)
	if err != nil {
		b.Fatal(err)
	}
	matcher, err := NewIPMatcher(rules, MatcherAsType_Target)
	if err != nil {
		b.Fatal(err)
	}
	ctx := ContextFromSession(sessionContext(nil, &session.Outbound{
		Target: net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 63}), 443),
	}))
	b.ReportAllocs()
	for b.Loop() {
		ipMatcherBenchmarkSink = matcher.Apply(ctx)
	}
}

func TestExactIPMatcherPreservesReverseAndAddressFamily(t *testing.T) {
	rules, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := geodata.IPReg.BuildIPMatcher(rules)
	if err != nil {
		t.Fatal(err)
	}
	matched := stdnetip.MustParseAddr("192.0.2.1")
	unmatched := stdnetip.MustParseAddr("192.0.2.2")
	ipv6 := stdnetip.MustParseAddr("2001:db8::1")
	if !matcher.MatchAddr(matched) || matcher.MatchAddr(unmatched) || matcher.MatchAddr(ipv6) {
		t.Fatal("positive exact matcher returned an unexpected result")
	}
	matcher.SetReverse(true)
	if matcher.MatchAddr(matched) || !matcher.MatchAddr(unmatched) || matcher.MatchAddr(ipv6) {
		t.Fatal("reversed exact matcher returned an unexpected result")
	}
}

func TestPickRouteTagMatchesPickRoute(t *testing.T) {
	router, ctx := benchmarkStaticRouter(t)
	route, err := router.PickRoute(ContextFromSession(ctx))
	if err != nil {
		t.Fatal(err)
	}
	outboundTag, ruleTag, err := router.PickRouteTag(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if outboundTag != route.OutboundTag || ruleTag != route.RuleTag {
		t.Fatalf("PickRouteTag() = (%q, %q), want (%q, %q)", outboundTag, ruleTag, route.OutboundTag, route.RuleTag)
	}
}

func TestRoutingRuleNeedsTargetIPs(t *testing.T) {
	tests := []struct {
		name string
		rule *RoutingRule
		want bool
	}{
		{"domain only", &RoutingRule{Domain: []*geodata.DomainRule{{}}}, false},
		{"target IP", &RoutingRule{Ip: []*geodata.IPRule{{}}}, true},
		{"source IP", &RoutingRule{SourceIp: []*geodata.IPRule{{}}}, false},
		{"local IP", &RoutingRule{LocalIp: []*geodata.IPRule{{}}}, false},
		{"domain and target IP", &RoutingRule{Domain: []*geodata.DomainRule{{}}, Ip: []*geodata.IPRule{{}}}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := routingRuleNeedsTargetIPs(test.rule); got != test.want {
				t.Fatalf("routingRuleNeedsTargetIPs() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestRouterNeedsSniffingAttributesLifecycle(t *testing.T) {
	router := new(Router)
	if err := router.Init(context.Background(), &Config{Rule: []*RoutingRule{{
		TargetTag: &RoutingRule_Tag{Tag: "DIRECT"},
		RuleTag:   "domain-only",
		Networks:  []net.Network{net.Network_TCP},
	}}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if router.NeedsSniffingAttributes() {
		t.Fatal("router without attribute rules requested HTTP attributes")
	}

	if err := router.ReloadRules(&Config{Rule: []*RoutingRule{{
		TargetTag: &RoutingRule_Tag{Tag: "DIRECT"},
		RuleTag:   "attribute-rule",
		Attributes: map[string]string{
			"user-agent": "benchmark",
		},
	}}}, true); err != nil {
		t.Fatal(err)
	}
	if !router.NeedsSniffingAttributes() {
		t.Fatal("router with attribute rule did not request HTTP attributes")
	}

	if err := router.RemoveRule("attribute-rule"); err != nil {
		t.Fatal(err)
	}
	if router.NeedsSniffingAttributes() {
		t.Fatal("router retained attribute requirement after rule removal")
	}
}

func TestBenchmarkStaticRouterMatches(t *testing.T) {
	router := new(Router)
	common.Must(router.Init(context.Background(), &Config{
		Rule: []*RoutingRule{{
			TargetTag: &RoutingRule_Tag{Tag: "DIRECT"},
			Networks:  []net.Network{net.Network_TCP},
		}},
	}, nil, nil, nil))
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 443),
	}})
	if _, err := router.PickRoute(ContextFromSession(ctx)); err != nil {
		t.Fatal(err)
	}
}

func TestSingleConditionBuildMatches(t *testing.T) {
	condition, err := (&RoutingRule{Networks: []net.Network{net.Network_TCP}}).BuildCondition()
	if err != nil {
		t.Fatal(err)
	}
	tcpContext := ContextFromSession(sessionContext(nil, &session.Outbound{Target: net.TCPDestination(net.DomainAddress("example.com"), 443)}))
	udpContext := ContextFromSession(sessionContext(nil, &session.Outbound{Target: net.UDPDestination(net.DomainAddress("example.com"), 443)}))
	if !condition.Apply(tcpContext) {
		t.Fatal("single TCP condition did not match TCP context")
	}
	if condition.Apply(udpContext) {
		t.Fatal("single TCP condition matched UDP context")
	}
}

// PickRouteTag decides as PickRoute does whatever the strategy, looks a target
// up at most once and only when a rule asks for its IP, and reuses its context
// without keeping anything of the last connection.
func TestPickRouteTagDecidesAsPickRoute(t *testing.T) {
	ipRules, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	domainRules, err := geodata.ParseDomainRules([]string{"a.example", "b.example"}, geodata.Domain_Domain)
	if err != nil {
		t.Fatal(err)
	}
	tag := func(tag string) *RoutingRule_Tag { return &RoutingRule_Tag{Tag: tag} }
	rules := []*RoutingRule{
		{TargetTag: tag("INBOUND"), InboundTag: []string{"special"}},
		{TargetTag: tag("LEVEL"), UserLevelList: &net.PortList{Range: []*net.PortRange{{From: 7, To: 7}}}},
		{TargetTag: tag("PROTOCOL"), Protocol: []string{"bittorrent"}},
		{TargetTag: tag("A"), Domain: domainRules[:1]},
		{TargetTag: tag("IP"), Ip: ipRules},
		{TargetTag: tag("B"), Domain: domainRules[1:]},
	}
	// Rules of the IP with another condition too, before the one of the IP alone.
	mixedRules := append([]*RoutingRule{{
		TargetTag: tag("IP-PORT"), Ip: ipRules, PortList: &net.PortList{Range: []*net.PortRange{{From: 53, To: 53}}},
	}}, rules...)
	for _, rules := range [][]*RoutingRule{rules, mixedRules} {
		for _, rule := range rules {
			rule.RuleTag = "rule of " + rule.GetTag()
		}
	}
	domainPort := func(name string, port net.Port) *session.Outbound {
		return &session.Outbound{Target: net.TCPDestination(net.DomainAddress(name), port)}
	}
	domain := func(name string) *session.Outbound { return domainPort(name, 443) }
	targetIP := func(last byte, port net.Port) *session.Outbound {
		return &session.Outbound{Target: net.TCPDestination(net.IPAddress([]byte{192, 0, 2, last}), port)}
	}
	// The tags wanted by strategy: as is, resolved if no rule matches, and
	// resolved first.
	type wanted struct{ asIs, ifNonMatch, onDemand string }
	always := func(tag string) wanted { return wanted{tag, tag, tag} }
	connections := []struct {
		name     string
		inbound  *session.Inbound
		outbound *session.Outbound
		content  *session.Content
		want     wanted
		mixed    wanted
	}{
		{"inbound", &session.Inbound{Tag: "special"}, domain("x.example"), nil, always("INBOUND"), always("INBOUND")},
		{"level", &session.Inbound{User: &protocol.MemoryUser{Level: 7}}, domain("x.example"), nil, always("LEVEL"), always("LEVEL")},
		{"protocol", nil, domain("x.example"), &session.Content{Protocol: "bittorrent"}, always("PROTOCOL"), always("PROTOCOL")},
		{"first domain", nil, domain("www.A.example"), nil, always("A"), always("A")},
		{"last domain", nil, domain("b.example"), nil, wanted{"B", "B", "IP"}, wanted{"B", "B", "IP"}},
		{"resolved", nil, domain("x.example"), nil, wanted{"", "IP", "IP"}, wanted{"", "IP", "IP"}},
		{"resolved, port 53", nil, domainPort("x.example", 53), nil, wanted{"", "IP", "IP"}, wanted{"", "IP-PORT", "IP-PORT"}},
		{"not to be resolved", nil, domain("x.example"), &session.Content{SkipDNSResolve: true}, always(""), always("")},
		{"IP", nil, targetIP(1, 443), nil, always("IP"), always("IP")},
		{"IP, port 53", nil, targetIP(1, 53), nil, always("IP"), always("IP-PORT")},
		{"sniffed IP", nil, &session.Outbound{
			Target:      net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 443),
			RouteTarget: net.TCPDestination(net.DomainAddress("b.example"), 443),
		}, nil, always("IP"), always("IP")},
		{"other IP", nil, targetIP(9, 443), nil, always(""), always("")},
	}
	for _, strategy := range []Config_DomainStrategy{Config_AsIs, Config_IpIfNonMatch, Config_IpOnDemand} {
		for name, rules := range map[string][]*RoutingRule{"IP rules": rules, "mixed rules": mixedRules} {
			client := &staticPerformanceDNS{ips: []net.IP{{192, 0, 2, 1}}}
			router := new(Router)
			if err := router.Init(t.Context(), &Config{DomainStrategy: strategy, Rule: rules}, client, nil, nil); err != nil {
				t.Fatal(err)
			}
			for _, connection := range connections {
				t.Run(fmt.Sprint(strategy, "/", name, "/", connection.name), func(t *testing.T) {
					ctx := sessionContext(connection.inbound, connection.outbound)
					if connection.content != nil {
						ctx = session.ContextWithContent(ctx, connection.content)
					}
					wants := connection.want
					if name == "mixed rules" {
						wants = connection.mixed
					}
					want := map[Config_DomainStrategy]string{
						Config_AsIs: wants.asIs, Config_IpIfNonMatch: wants.ifNonMatch, Config_IpOnDemand: wants.onDemand,
					}[strategy]
					wantRule, wantErr := "rule of "+want, error(nil)
					if want == "" {
						wantRule, wantErr = "", common.ErrNoClue
					}
					wantLookups := int64(0)
					if strategy != Config_AsIs && strings.HasPrefix(connection.name, "resolved") || strategy == Config_IpOnDemand && (connection.name == "last domain" || connection.name == "sniffed IP") {
						wantLookups = 1
					}
					before := client.lookups.Load()
					route, err := router.PickRoute(ContextFromSession(ctx))
					if lookups := int64(client.lookups.Load() - before); lookups != wantLookups {
						t.Errorf("PickRoute looked the target up %d times, want %d", lookups, wantLookups)
					}
					if err != wantErr || err == nil && (route.OutboundTag != want || route.RuleTag != wantRule) {
						t.Errorf("PickRoute = %+v, %v, want %q, %v", route, err, want, wantErr)
					}
					before = client.lookups.Load()
					got, gotRule, err := router.PickRouteTag(ctx)
					if got != want || gotRule != wantRule || err != wantErr {
						t.Errorf("PickRouteTag = %q, %q, %v, want %q, %q, %v", got, gotRule, err, want, wantRule, wantErr)
					}
					if lookups := int64(client.lookups.Load() - before); lookups != wantLookups {
						t.Errorf("PickRouteTag looked the target up %d times, want %d", lookups, wantLookups)
					}
				})
			}
			before := client.lookups.Load()
			if _, _, err := router.PickRouteTag(sessionContext(&session.Inbound{Tag: "special"}, domain("x.example"))); err != nil {
				t.Fatal(err)
			}
			if client.lookups.Load() != before {
				t.Errorf("%v, %s: a rule that matches without the IP looked it up", strategy, name)
			}
			if kept, _ := router.tagContexts.Get().(*tagContext); kept != nil && !reflect.DeepEqual(kept, new(tagContext)) {
				t.Errorf("%v, %s: the reused context keeps %+v", strategy, name, kept)
			}
		}
	}
}

// Routing reads the tag, ports, domain, user and protocol of the connection's
// session, also where another context wraps it and where a later session takes
// the place of a part.
func TestContextFromSessionReadsTheWholeConnection(t *testing.T) {
	connection := session.ContextWithConnection(t.Context(), 42,
		session.Inbound{
			Tag:    "vless-in",
			Source: net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 10}), 12345),
			Local:  net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 20}), 443),
			User:   &protocol.MemoryUser{Email: "user", Level: 7},

			VlessRoute: 99,
		},
		session.Outbound{Target: net.TCPDestination(net.DomainAddress("example.com"), 8443)},
		session.Content{Protocol: "tls"},
	)
	wrapped := context.WithValue(connection, struct{ name string }{"wrapper"}, true)
	overridden := session.ContextWithOutbounds(wrapped, []*session.Outbound{{Target: net.UDPDestination(net.DomainAddress("mux.example"), 53)}})
	for name, c := range map[string]struct {
		ctx     context.Context
		domain  string
		port    net.Port
		network net.Network
	}{
		"connection": {connection, "example.com", 8443, net.Network_TCP},
		"wrapped":    {wrapped, "example.com", 8443, net.Network_TCP},
		"overridden": {overridden, "mux.example", 53, net.Network_UDP},
	} {
		got := ContextFromSession(c.ctx)
		if got.InboundTag != "vless-in" || got.SourcePort != 12345 || got.LocalPort != 443 || got.User != "user" || got.UserLevel != 7 || got.VlessRoute != 99 || got.Protocol != "tls" {
			t.Errorf("%s: of the inbound and the content %+v", name, got)
		}
		if got.TargetDomain != c.domain || got.TargetPort != c.port || got.Network != c.network {
			t.Errorf("%s: target %s:%d over %v, want %s:%d over %v", name, got.TargetDomain, got.TargetPort, got.Network, c.domain, c.port, c.network)
		}
	}
}
