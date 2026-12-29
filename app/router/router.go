package router

import (
	"context"
	"maps"
	"strings"
	"sync"
	"sync/atomic"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/geodata/strmatcher"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

// Router selects an outbound handler for a request. Its zero value disables routing rules.
type Router struct {
	domainStrategy      Config_DomainStrategy
	rules               atomic.Pointer[[]*Rule]
	domainOnlyRules     int
	domainRuleIndex     *strmatcher.MphMatcherGroup
	nonAggregateRules   []indexedRule
	simpleTargetIPRules bool
	// script is compiled in Init; activeScript holds it once Start has
	// started its pool. Until then routing takes the JSON rules
	// (docs/FORK.md).
	script       *scriptEngine
	activeScript atomic.Pointer[scriptEngine]
	balancers    atomic.Pointer[map[string]*Balancer]
	dns          dns.Client

	ctx                     context.Context
	ohm                     outbound.Manager
	observer                observatory.Observatory
	mu                      sync.Mutex
	tagContexts             sync.Pool // of *tagContext
	needsSniffingAttributes atomic.Bool
}

type indexedRule struct {
	index int
	rule  *Rule
}

// Route records the selected outbound and the rule that matched.
type Route struct {
	*Context
	OutboundGroupTags []string
	OutboundTag       string
	RuleTag           string
}

func (r *Router) currentRules() []*Rule {
	if pointer := r.rules.Load(); pointer != nil {
		return *pointer
	}
	return nil
}

func (r *Router) currentBalancers() map[string]*Balancer {
	if pointer := r.balancers.Load(); pointer != nil {
		return *pointer
	}
	return map[string]*Balancer{}
}

// Init initializes the Router.
func (r *Router) Init(ctx context.Context, config *Config, d dns.Client, ohm outbound.Manager, observer observatory.Observatory) error {
	r.domainStrategy = config.DomainStrategy
	r.dns = d
	r.ctx = ctx
	r.ohm = ohm
	r.observer = observer
	r.needsSniffingAttributes.Store(false)

	if config.Script != "" {
		script, err := newScriptEngine(config.Script)
		if err != nil {
			return errors.New("failed to prepare routing script").Base(err)
		}
		r.script = script
	}

	r.rules.Store(new([]*Rule))
	r.balancers.Store(&map[string]*Balancer{})
	return r.ReloadRules(config, false)
}

func (r *Router) PickRoute(ctx *Context) (*Route, error) {
	if r.rules.Load() == nil {
		return nil, common.ErrNoClue
	}
	if script := r.activeScript.Load(); script != nil {
		return script.pickRoute(ctx)
	}

	originalCtx := ctx
	rule, ctx, err := r.pickRouteInternal(ctx)
	if err != nil {
		return nil, err
	}
	tag, err := rule.GetTag()
	if err != nil {
		return nil, err
	}
	if rule.Webhook != nil {
		rule.Webhook.Fire(originalCtx, tag)
	}
	return &Route{Context: ctx, OutboundTag: tag, RuleTag: rule.RuleTag}, nil
}

// PickRouteTag returns the part of a route decision used by the dispatcher for
// the connection of ctx without allocating a Context or a Route. PickRoute
// remains for callers that need them. A routing script decides here exactly as
// it does in PickRoute.
func (r *Router) PickRouteTag(ctx context.Context) (outboundTag string, ruleTag string, err error) {
	if r.rules.Load() == nil {
		return "", "", common.ErrNoClue
	}
	if script := r.activeScript.Load(); script != nil {
		route, err := script.pickRoute(ContextFromSession(ctx))
		if err != nil {
			return "", "", err
		}
		return route.OutboundTag, route.RuleTag, nil
	}

	routeCtx, _ := r.tagContexts.Get().(*tagContext)
	if routeCtx == nil {
		routeCtx = new(tagContext)
	}
	routeCtx.setSession(ctx)
	outboundTag, ruleTag, err = r.pickTag(routeCtx)
	routeCtx.reset()
	r.tagContexts.Put(routeCtx)
	return outboundTag, ruleTag, err
}

func (r *Router) pickTag(ctx *tagContext) (outboundTag string, ruleTag string, err error) {
	rule, err := r.pickRouteTagInternal(ctx)
	if err != nil {
		return "", "", err
	}
	tag, err := rule.GetTag()
	if err != nil {
		return "", "", err
	}
	if rule.Webhook != nil {
		rule.Webhook.Fire(&ctx.Context, tag)
	}
	return tag, rule.RuleTag, nil
}

func (r *Router) AddRule(config *serial.TypedMessage, shouldAppend bool) error {
	if r.rules.Load() == nil {
		return common.ErrNoClue
	}
	inst, err := config.GetInstance()
	if err != nil {
		return err
	}
	if c, ok := inst.(*Config); ok {
		return r.ReloadRules(c, shouldAppend)
	}
	return errors.New("AddRule: config type error")
}

func (r *Router) ReloadRules(config *Config, shouldAppend bool) error {
	if r.rules.Load() == nil {
		return common.ErrNoClue
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	oldRules := r.currentRules()
	oldBalancers := r.currentBalancers()

	var newRules []*Rule
	newBalancers := make(map[string]*Balancer)
	existTags := make(map[string]bool, len(oldRules)+len(config.Rule))
	kept := 0
	if shouldAppend {
		newRules = append(newRules, oldRules...)
		maps.Copy(newBalancers, oldBalancers)
		kept = len(newRules)
		for _, rule := range oldRules {
			existTags[rule.RuleTag] = true
		}
	}

	closeCreated := func() {
		closeWebhooks(newRules[kept:])
	}

	for _, rule := range config.BalancingRule {
		if _, found := newBalancers[rule.Tag]; found {
			closeCreated()
			return errors.New("duplicate balancer tag")
		}
		balancer, err := rule.Build(r.ctx, r.ohm, r.observer)
		if err != nil {
			closeCreated()
			return err
		}
		newBalancers[rule.Tag] = balancer
	}

	for _, rule := range config.Rule {
		if rule.GetRuleTag() != "" && existTags[rule.GetRuleTag()] {
			closeCreated()
			return errors.New("duplicate ruleTag ", rule.GetRuleTag())
		}
		cond, err := rule.BuildCondition()
		if err != nil {
			closeCreated()
			return err
		}
		rr := &Rule{
			Condition:       cond,
			Tag:             rule.GetTag(),
			RuleTag:         rule.GetRuleTag(),
			needsTargetIPs:  routingRuleNeedsTargetIPs(rule),
			needsAttributes: len(rule.GetAttributes()) != 0,
		}
		rr.domainMatcher, _ = cond.(*DomainMatcher)
		rr.targetIPMatcher, _ = cond.(*IPMatcher)
		if rr.domainMatcher != nil {
			rr.domainAggregate = aggregateDomainMatchers(rule)
		}
		if wh := rule.GetWebhook(); wh != nil {
			notifier, err := NewWebhookNotifier(r.ctx, wh)
			if err != nil {
				closeCreated()
				return err
			}
			rr.Webhook = notifier
		}
		if btag := rule.GetBalancingTag(); len(btag) > 0 {
			brule, found := newBalancers[btag]
			if !found {
				if rr.Webhook != nil {
					rr.Webhook.Close()
				}
				closeCreated()
				return errors.New("balancer ", btag, " not found")
			}
			rr.Balancer = brule
		}
		existTags[rr.RuleTag] = true
		newRules = append(newRules, rr)
	}

	r.publishRoutingTable(newRules, newBalancers)
	if !shouldAppend {
		closeWebhooks(oldRules)
	}
	return nil
}

func (r *Router) publishRoutingTable(rules []*Rule, balancers map[string]*Balancer) {
	r.updateDomainOnlyRuleCount(rules)
	needsAttributes := false
	for _, rule := range rules {
		if rule.needsAttributes {
			needsAttributes = true
			break
		}
	}
	r.needsSniffingAttributes.Store(needsAttributes)
	r.balancers.Store(&balancers)
	r.rules.Store(&rules)
}

func (r *Router) RuleExists(tag string) bool {
	if tag == "" {
		return false
	}
	for _, rule := range r.currentRules() {
		if rule.RuleTag == tag {
			return true
		}
	}
	return false
}

func (r *Router) RemoveRule(tag string) error {
	if r.rules.Load() == nil {
		return common.ErrNoClue
	}
	if tag == "" {
		return errors.New("empty tag name!")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	oldRules := r.currentRules()
	newRules := make([]*Rule, 0, len(oldRules))
	var removed []*Rule
	for _, rule := range oldRules {
		if rule.RuleTag != tag {
			newRules = append(newRules, rule)
		} else {
			removed = append(removed, rule)
		}
	}
	r.publishRoutingTable(newRules, r.currentBalancers())
	closeWebhooks(removed)
	return nil
}

// NeedsSniffingAttributes reports whether any active route rule, or a routing
// script, may consume HTTP attributes. The dispatcher uses it to avoid
// collecting unused headers.
func (r *Router) NeedsSniffingAttributes() bool {
	return r.activeScript.Load() != nil || r.needsSniffingAttributes.Load()
}

func (r *Router) ListRule() []*Route {
	if r.rules.Load() == nil {
		return nil
	}
	rules := r.currentRules()
	ruleList := make([]*Route, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, &Route{
			OutboundTag: rule.Tag,
			RuleTag:     rule.RuleTag,
		})
	}
	return ruleList
}

func (r *Router) pickRouteInternal(ctx *Context) (*Rule, *Context, error) {
	// SkipDNSResolve is set from DNS module.
	// the DOH remote server maybe a domain name,
	// this prevents cycle resolving dead loop
	skipDNSResolve := ctx.SkipDNSResolve

	if r.domainStrategy == Config_IpOnDemand && !skipDNSResolve {
		ctx = contextWithDNSClient(r.ctx, ctx, r.dns)
	}

	rules := r.currentRules()

	if rule := r.matchRule(ctx, rules); rule != nil {
		return rule, ctx, nil
	}

	if r.domainStrategy != Config_IpIfNonMatch || len(ctx.TargetDomain) == 0 || skipDNSResolve {
		return nil, ctx, common.ErrNoClue
	}

	ctx = contextWithDNSClient(r.ctx, ctx, r.dns)

	// Try applying rules again if we have IPs.
	for _, rule := range rules {
		if !rule.needsTargetIPs {
			continue
		}
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	return nil, ctx, common.ErrNoClue
}

func (r *Router) matchRule(ctx *Context, rules []*Rule) *Rule {
	if r.domainOnlyRules < 2 {
		for _, rule := range rules {
			if rule.Apply(ctx) {
				return rule
			}
		}
		return nil
	}
	return r.matchRuleForDomain(ctx, rules, normalizeRoutingDomain(ctx.TargetDomain), false)
}

func (r *Router) matchRuleForDomain(ctx *Context, rules []*Rule, domain string, skipTargetIPRules bool) *Rule {
	if r.domainRuleIndex != nil {
		aggregateRule := -1
		if domain != "" {
			if index, found := r.domainRuleIndex.MatchFirst(domain); found {
				aggregateRule = int(index)
			}
		}
		for _, candidate := range r.nonAggregateRules {
			if aggregateRule >= 0 && candidate.index > aggregateRule {
				break
			}
			matched := false
			if skipTargetIPRules && candidate.rule.needsTargetIPs {
				continue
			} else if candidate.rule.domainMatcher != nil {
				matched = domain != "" && candidate.rule.domainMatcher.DomainMatcher.MatchAny(domain)
			} else {
				matched = candidate.rule.Apply(ctx)
			}
			if matched {
				return candidate.rule
			}
		}
		if aggregateRule >= 0 && aggregateRule < len(rules) {
			return rules[aggregateRule]
		}
	} else {
		for _, rule := range rules {
			matched := false
			if skipTargetIPRules && rule.needsTargetIPs {
				continue
			} else if rule.domainMatcher != nil {
				matched = domain != "" && rule.domainMatcher.DomainMatcher.MatchAny(domain)
			} else {
				matched = rule.Apply(ctx)
			}
			if matched {
				return rule
			}
		}
	}
	return nil
}

func normalizeRoutingDomain(domain string) string {
	for index := range len(domain) {
		character := domain[index]
		if (character >= 'A' && character <= 'Z') || character >= 0x80 {
			return strings.ToLower(domain)
		}
	}
	return domain
}

// pickRouteTagInternal is pickRouteInternal on a context of its own, which it
// changes instead of making another one for the resolved target.
func (r *Router) pickRouteTagInternal(ctx *tagContext) (*Rule, error) {
	rules := r.currentRules()
	resolves := ctx.TargetDomain != "" && !ctx.SkipDNSResolve
	if r.domainStrategy == Config_IpOnDemand && resolves {
		ctx.resolve(r.dns)
	}

	var rule *Rule
	if r.domainStrategy == Config_IpIfNonMatch && r.domainOnlyRules >= 2 {
		_, hasTargetIP := ctx.directIP(MatcherAsType_Target)
		rule = r.matchRuleForDomain(&ctx.Context, rules, normalizeRoutingDomain(ctx.TargetDomain), !hasTargetIP)
	} else {
		rule = r.matchRule(&ctx.Context, rules)
	}
	if rule != nil {
		return rule, nil
	}
	if r.domainStrategy != Config_IpIfNonMatch || !resolves {
		return nil, common.ErrNoClue
	}

	// Try applying rules again if we have IPs.
	ctx.resolve(r.dns)
	if r.simpleTargetIPRules {
		singleIP, hasSingleIP := ctx.directIP(MatcherAsType_Target)
		var ips []net.IP
		if !hasSingleIP {
			ips = ctx.GetTargetIPs()
		}
		for _, candidate := range rules {
			matcher := candidate.targetIPMatcher
			if matcher == nil {
				continue
			}
			matched := false
			if hasSingleIP {
				matched = matcher.matcher.MatchAddr(singleIP)
			} else {
				matched = matcher.matcher.AnyMatch(ips)
			}
			if matched {
				return candidate, nil
			}
		}
		return nil, common.ErrNoClue
	}
	for _, rule := range rules {
		if rule.needsTargetIPs && rule.Apply(&ctx.Context) {
			return rule, nil
		}
	}
	return nil, common.ErrNoClue
}

func (r *Router) updateDomainOnlyRuleCount(rules []*Rule) {
	count := 0
	aggregateCount := 0
	hasTargetIPRules := false
	simpleTargetIPRules := true
	for _, rule := range rules {
		if rule.domainMatcher != nil {
			count++
		}
		if len(rule.domainAggregate) != 0 {
			aggregateCount++
		}
		if rule.needsTargetIPs {
			hasTargetIPRules = true
			if rule.targetIPMatcher == nil {
				simpleTargetIPRules = false
			}
		}
	}
	r.simpleTargetIPRules = hasTargetIPRules && simpleTargetIPRules
	r.domainOnlyRules = count
	r.domainRuleIndex = nil
	r.nonAggregateRules = nil
	if aggregateCount < 2 {
		return
	}
	index := strmatcher.NewMphMatcherGroup()
	for ruleIndex, rule := range rules {
		for _, matcher := range rule.domainAggregate {
			switch matcher := matcher.(type) {
			case strmatcher.DomainMatcher:
				index.AddDomainMatcher(matcher, uint32(ruleIndex))
			case strmatcher.FullMatcher:
				index.AddFullMatcher(matcher, uint32(ruleIndex))
			}
		}
	}
	common.Must(index.Build())
	r.domainRuleIndex = index
	for ruleIndex, rule := range rules {
		if len(rule.domainAggregate) == 0 {
			r.nonAggregateRules = append(r.nonAggregateRules, indexedRule{index: ruleIndex, rule: rule})
		}
	}
}

func aggregateDomainMatchers(rule *RoutingRule) []strmatcher.Matcher {
	matchers := make([]strmatcher.Matcher, 0, len(rule.GetDomain()))
	for _, domainRule := range rule.GetDomain() {
		custom := domainRule.GetCustom()
		if custom == nil {
			return nil
		}
		var matcherType strmatcher.Type
		switch custom.GetType() {
		case geodata.Domain_Domain:
			matcherType = strmatcher.Domain
		case geodata.Domain_Full:
			matcherType = strmatcher.Full
		default:
			return nil
		}
		matcher, err := matcherType.New(strings.ToLower(custom.GetValue()))
		if err != nil {
			return nil
		}
		matchers = append(matchers, matcher)
	}
	return matchers
}

func routingRuleNeedsTargetIPs(rule *RoutingRule) bool {
	return len(rule.GetIp()) != 0
}

// Start implements common.Runnable.
func (r *Router) Start() error {
	if r.script != nil {
		if err := r.script.start(r); err != nil {
			return errors.New("failed to initialize routing script").Base(err)
		}
		r.activeScript.Store(r.script)
	}
	return nil
}

// closeWebhooks closes all webhook notifiers in the given rule set.
func closeWebhooks(rules []*Rule) {
	for _, rule := range rules {
		if rule.Webhook != nil {
			rule.Webhook.Close()
		}
	}
}

// Close implements common.Closable.
func (r *Router) Close() error {
	if r.script != nil {
		r.activeScript.Store(nil)
		r.script.close()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	closeWebhooks(r.currentRules())
	return nil
}

// Enabled reports whether routing was configured.
func (r *Router) Enabled() bool {
	return r != nil && r.rules.Load() != nil
}
