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
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/geodata/strmatcher"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

// Router selects an outbound handler for a request. Its zero value disables routing rules.
type Router struct {
	domainStrategy Config_DomainStrategy
	table          atomic.Pointer[ruleTable]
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
	resolvableContexts      sync.Pool
	needsSniffingAttributes atomic.Bool
}

// ruleTable is the rules with what is derived from them. It does not change
// once it is published, and a decision takes all of it from one table: a
// reload replaces the table while connections are routed.
type ruleTable struct {
	rules               []*Rule
	domainOnlyRules     int
	domainRuleIndex     *strmatcher.MphMatcherGroup
	nonAggregateRules   []indexedRule
	simpleTargetIPRules bool
}

type indexedRule struct {
	index int
	rule  *Rule
}

// Route is an implementation of routing.Route.
type Route struct {
	routing.Context
	outboundGroupTags []string
	outboundTag       string
	ruleTag           string
}

var noRules ruleTable

func (r *Router) currentTable() *ruleTable {
	if table := r.table.Load(); table != nil {
		return table
	}
	return &noRules
}

func (r *Router) currentRules() []*Rule { return r.currentTable().rules }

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

	r.table.Store(new(ruleTable))
	r.balancers.Store(&map[string]*Balancer{})
	return r.ReloadRules(config, false)
}

func (r *Router) PickRoute(ctx routing.Context) (routing.Route, error) {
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
	return &Route{Context: ctx, outboundTag: tag, ruleTag: rule.RuleTag}, nil
}

// PickRouteTag returns the part of a route decision used by the dispatcher
// without allocating a Route wrapper. PickRoute remains the stable feature API
// for callers that need the resolved routing context or group tags. A routing
// script decides here exactly as it does in PickRoute.
func (r *Router) PickRouteTag(ctx routing.Context) (outboundTag string, ruleTag string, err error) {
	if script := r.activeScript.Load(); script != nil {
		route, err := script.pickRoute(ctx)
		if err != nil {
			return "", "", err
		}
		return route.GetOutboundTag(), route.GetRuleTag(), nil
	}

	originalCtx := ctx
	var rule *Rule
	if r.domainStrategy == Config_IpIfNonMatch {
		rule, err = r.pickRouteTagIPIfNonMatch(ctx)
	} else {
		rule, _, err = r.pickRouteInternal(ctx)
	}
	if err != nil {
		return "", "", err
	}
	tag, err := rule.GetTag()
	if err != nil {
		return "", "", err
	}
	if rule.Webhook != nil {
		rule.Webhook.Fire(originalCtx, tag)
	}
	return tag, rule.RuleTag, nil
}

// AddRule implements routing.Router.
func (r *Router) AddRule(config *serial.TypedMessage, shouldAppend bool) error {
	if r.table.Load() == nil {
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
	if r.table.Load() == nil {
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
		if matcher, ok := cond.(*IPMatcher); ok && matcher.asType == MatcherAsType_Target {
			rr.targetIPMatcher = matcher
		}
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
	table := newRuleTable(rules)
	needsAttributes := false
	for _, rule := range rules {
		if rule.needsAttributes {
			needsAttributes = true
			break
		}
	}
	r.needsSniffingAttributes.Store(needsAttributes)
	r.balancers.Store(&balancers)
	r.table.Store(table)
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

// RemoveRule implements routing.Router.
func (r *Router) RemoveRule(tag string) error {
	if r.table.Load() == nil {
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

// ListRule implements routing.Router
func (r *Router) ListRule() []routing.Route {
	if r.table.Load() == nil {
		return nil
	}
	rules := r.currentRules()
	ruleList := make([]routing.Route, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, &Route{
			outboundTag: rule.Tag,
			ruleTag:     rule.RuleTag,
		})
	}
	return ruleList
}

func (r *Router) pickRouteInternal(ctx routing.Context) (*Rule, routing.Context, error) {
	table := r.currentTable()
	if r.domainStrategy == Config_IpOnDemand {
		// SkipDNSResolve is set from DNS module. The DOH remote server may be
		// a domain name, so resolving it again would create a cycle.
		if !ctx.GetSkipDNSResolve() {
			ctx = contextWithDNSClient(r.ctx, ctx, r.dns)
		}
	}

	if rule := table.matchRule(ctx); rule != nil {
		return rule, ctx, nil
	}

	if r.domainStrategy != Config_IpIfNonMatch || len(ctx.GetTargetDomain()) == 0 || ctx.GetSkipDNSResolve() {
		return nil, ctx, common.ErrNoClue
	}

	ctx = contextWithDNSClient(r.ctx, ctx, r.dns)

	// Try applying rules again if we have IPs.
	for _, rule := range table.rules {
		if !rule.needsTargetIPs {
			continue
		}
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	return nil, ctx, common.ErrNoClue
}

func (t *ruleTable) matchRule(ctx routing.Context) *Rule {
	if t.domainOnlyRules < 2 {
		for _, rule := range t.rules {
			if rule.Apply(ctx) {
				return rule
			}
		}
		return nil
	}
	return t.matchRuleForDomain(ctx, normalizeRoutingDomain(ctx.GetTargetDomain()), false)
}

func (t *ruleTable) matchRuleForDomain(ctx routing.Context, domain string, skipTargetIPRules bool) *Rule {
	if t.domainRuleIndex != nil {
		aggregateRule := -1
		if domain != "" {
			if index, found := t.domainRuleIndex.MatchFirst(domain); found {
				aggregateRule = int(index)
			}
		}
		for _, candidate := range t.nonAggregateRules {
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
		if aggregateRule >= 0 {
			return t.rules[aggregateRule]
		}
	} else {
		for _, rule := range t.rules {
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

func (r *Router) pickRouteTagIPIfNonMatch(ctx routing.Context) (*Rule, error) {
	table := r.currentTable()
	var rule *Rule
	targetDomain := ""
	if table.domainOnlyRules >= 2 {
		targetDomain = ctx.GetTargetDomain()
		rule = table.matchRuleForDomain(ctx, normalizeRoutingDomain(targetDomain), len(ctx.GetTargetIPs()) == 0)
	} else {
		rule = table.matchRule(ctx)
	}
	if rule != nil {
		return rule, nil
	}
	if targetDomain == "" {
		targetDomain = ctx.GetTargetDomain()
	}
	if targetDomain == "" || ctx.GetSkipDNSResolve() {
		return nil, common.ErrNoClue
	}
	if table.simpleTargetIPRules {
		resolved := NewResolvableContext(ctx, r.dns)
		resolved.ResetWithDomain(r.ctx, ctx, r.dns, targetDomain)
		singleIP, hasSingleIP := resolved.GetTargetNetIPAddr()
		var ips []net.IP
		if !hasSingleIP {
			ips = resolved.GetTargetIPs()
		}
		for _, candidate := range table.rules {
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
	resolved, _ := r.resolvableContexts.Get().(*ResolvableContext)
	if resolved == nil {
		resolved = new(ResolvableContext)
	}
	resolved.ResetWithDomain(r.ctx, ctx, r.dns, targetDomain)
	var matched *Rule
	for _, rule := range table.rules {
		if rule.needsTargetIPs && rule.Apply(resolved) {
			matched = rule
			break
		}
	}
	resolved.Reset(nil, nil)
	r.resolvableContexts.Put(resolved)
	if matched != nil {
		return matched, nil
	}
	return nil, common.ErrNoClue
}

func newRuleTable(rules []*Rule) *ruleTable {
	table := &ruleTable{rules: rules}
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
	table.simpleTargetIPRules = hasTargetIPRules && simpleTargetIPRules
	table.domainOnlyRules = count
	if aggregateCount < 2 {
		return table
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
	table.domainRuleIndex = index
	for ruleIndex, rule := range rules {
		if len(rule.domainAggregate) == 0 {
			table.nonAggregateRules = append(table.nonAggregateRules, indexedRule{index: ruleIndex, rule: rule})
		}
	}
	return table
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

// GetOutboundGroupTags implements routing.Route.
func (r *Route) GetOutboundGroupTags() []string {
	return r.outboundGroupTags
}

// GetOutboundTag implements routing.Route.
func (r *Route) GetOutboundTag() string {
	return r.outboundTag
}

func (r *Route) GetRuleTag() string {
	return r.ruleTag
}

// Enabled reports whether routing was configured.
func (r *Router) Enabled() bool {
	return r != nil && r.table.Load() != nil
}
