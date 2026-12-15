package dispatcher

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

var (
	errSniffingTimeout = errors.New("timeout on sniffing")
	// errSniffingPastView ends a sniff that needs more data than the cache
	// shows a sniffer: reading on would only cache the client's upload.
	errSniffingPastView = errors.New("sniffing needs more data than the cache shows")
)

// Native readers own attempted-input accounting, timeout and interruption.
type nativeReader interface {
	buf.TimeoutReader
	common.Interruptible
	SetUplinkCounter(stats.Counter)
}

type cachedReader struct {
	sync.Mutex
	reader  buf.TimeoutReader // *pipe.Reader or *buf.TimeoutWrapperReader
	cache   buf.MultiBuffer
	scratch *buf.Buffer
	// datagrams holds the cached buffers the last payload concatenates, each
	// on its own: the datagrams of a UDP flow.
	datagrams [][]byte
	// ended is the error, such as io.EOF, that ended the input during
	// sniffing; a read returns it once the cache is read, instead of reading
	// the input past its end (docs/FORK.md).
	ended error
}

func newCachedReader(reader buf.TimeoutReader) *cachedReader {
	return &cachedReader{reader: reader}
}

func (r *cachedReader) Cache(deadline time.Duration) ([]byte, error) {
	mb, err := r.reader.ReadMultiBufferTimeout(deadline)
	if err != nil {
		// A read may return its last batch with the error, such as EOF: it
		// stays in the cache for the outbound, and the error with it
		// (docs/FORK.md).
		r.Lock()
		r.cacheLocked(mb)
		if err != buf.ErrReadTimeout {
			r.ended = err
		}
		r.Unlock()
		return nil, err
	}
	r.Lock()
	r.cacheLocked(mb)
	if len(r.cache) == 1 && r.cache[0] != nil {
		payload := r.cache[0].Bytes()
		r.Unlock()
		return payload, nil
	}
	if r.scratch == nil {
		r.scratch = buf.NewWithSize(32767)
	}
	r.scratch.Clear()
	rawBytes := r.scratch.Extend(min(r.cache.Len(), r.scratch.Cap()))
	n := r.cache.Copy(rawBytes)
	r.scratch.Resize(0, int32(n))
	r.Unlock()
	return r.scratch.Bytes(), nil
}

// cacheLocked adds mb to the cache; a batch of empty buffers goes back to
// the pool.
func (r *cachedReader) cacheLocked(mb buf.MultiBuffer) {
	switch {
	case mb.IsEmpty():
		buf.ReleaseMulti(mb)
	case r.cache.IsEmpty():
		r.cache = mb
	default:
		r.cache, _ = buf.MergeMulti(r.cache, mb)
	}
}

// Datagrams returns the buffers the payload the last Cache returned
// concatenates, each on its own, as far as that payload holds them whole, and
// the first however long: the datagrams of a UDP flow as the outbound sends
// them, even where an inbound merged or split the client's datagrams. Freedom
// sends each buffer of a UDP link as a datagram of its own, and the framings
// of the proxy outbounds carry each buffer of up to quic.MaxProxiedDatagram
// bytes whole to their servers. A proxy outbound may drop a longer one, so the
// QUIC sniffer names no server once it meets one, even the first. Like the
// payload, they are borrowed until the cache is read.
func (r *cachedReader) Datagrams() [][]byte {
	r.Lock()
	defer r.Unlock()
	if cap(r.datagrams) < len(r.cache) {
		// Room for the first few datagrams at once, as the cache grows.
		r.datagrams = make([][]byte, 0, max(len(r.cache), 4))
	}
	r.datagrams = r.datagrams[:0]
	size := int32(0)
	for _, b := range r.cache {
		// A payload of several buffers holds as many bytes as the scratch;
		// the first buffer is lent however long, so that the sniffers judge
		// the flow rather than wait for more.
		if len(r.datagrams) > 0 && size+b.Len() > r.scratch.Len() {
			break
		}
		r.datagrams = append(r.datagrams, b.Bytes())
		size += b.Len()
	}
	return r.datagrams
}

// holdsMoreThan reports whether the cache holds bytes past payload, the
// payload the last Cache returned: once it does, the payload is all a sniffer
// sees of the cache, and further reads cannot show it more.
func (r *cachedReader) holdsMoreThan(payload []byte) bool {
	r.Lock()
	defer r.Unlock()
	return int(r.cache.Len()) > len(payload)
}

func (r *cachedReader) readInternal() buf.MultiBuffer {
	mb, _, _ := r.readCached()
	return mb
}

// readCached returns the cache, or once it is read and the input ended
// during sniffing, the error that ended it; done reports that either is set.
func (r *cachedReader) readCached() (mb buf.MultiBuffer, err error, done bool) {
	r.Lock()
	defer r.Unlock()

	if r.cache != nil && !r.cache.IsEmpty() {
		mb = r.cache
		r.cache = nil
		r.datagrams = nil
		if r.scratch != nil {
			r.scratch.Release()
			r.scratch = nil
		}
		// The bytes come first, on their own: readers such as the DNS
		// proxy's and EndpointOverrideReader drop a batch that comes with
		// an error. The error follows on the next read.
		return mb, nil, true
	}
	return nil, r.ended, r.ended != nil
}

func (r *cachedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if mb, err, done := r.readCached(); done {
		return mb, err
	}

	return r.reader.ReadMultiBuffer()
}

func (r *cachedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if mb, err, done := r.readCached(); done {
		return mb, err
	}

	return r.reader.ReadMultiBufferTimeout(timeout)
}

func (r *cachedReader) Interrupt() {
	r.Lock()
	if r.cache != nil {
		r.cache = buf.ReleaseMulti(r.cache)
	}
	r.datagrams = nil
	if r.scratch != nil {
		r.scratch.Release()
		r.scratch = nil
	}
	r.Unlock()
	common.Interrupt(r.reader)
	// A read that the sniffing timeout left pending has no consumer once
	// the link is interrupted: what it returns goes back to the pool
	// (docs/FORK.md). A pipe reader has no pending read to abandon.
	if wrapper, ok := r.reader.(interface{ Abandon() }); ok {
		wrapper.Abandon()
	}
}

// DefaultDispatcher is a default implementation of Dispatcher.
type DefaultDispatcher struct {
	ohm                 outbound.Manager
	router              routeSource
	routePicker         routeTagPicker
	sniffingRequirement sniffingAttributeRequirement
	policy              *policy.Instance
	stats               *stats.Instance
	fdns                dns.FakeDNSEngine
	snifferTemplate     Sniffer
	detourCache         atomic.Pointer[detourCache]
	presenceProvider    session.PresenceProvider
}

type detourCacheKey struct {
	inbound  string
	outbound string
	route    uint8
}

type detourCacheEntry struct {
	key   detourCacheKey
	value string
}

type detourCache struct {
	entries []detourCacheEntry
	index   map[detourCacheKey]string
}

const detourIndexThreshold = 16

type routeTagPicker interface {
	PickRouteTag(ctx routing.Context) (outboundTag string, ruleTag string, err error)
}

type sniffingAttributeRequirement interface {
	NeedsSniffingAttributes() bool
}

func (d *DefaultDispatcher) configureSniffingAttributes(content *session.Content) {
	content.SkipSniffingAttributes = false
	requirement := d.sniffingRequirement
	if requirement == nil {
		requirement, _ = d.router.(sniffingAttributeRequirement)
	}
	if requirement != nil {
		content.SkipSniffingAttributes = !requirement.NeedsSniffingAttributes()
	}
}

// routeSource is the part of the router the dispatcher calls; tests give
// their own.
type routeSource interface {
	PickRoute(ctx routing.Context) (routing.Route, error)
}

func (d *DefaultDispatcher) connectionSniffer(ctx context.Context) Sniffer {
	if d.snifferTemplate.sniffer != nil {
		return d.snifferTemplate
	}
	return newSniffer(ctx, d.fdns)
}

func (d *DefaultDispatcher) detour(inboundTag, outboundTag string, route int) string {
	if inboundTag == "" {
		return outboundTag
	}
	key := detourCacheKey{inbound: inboundTag, outbound: outboundTag, route: uint8(route)}
	if cache := d.detourCache.Load(); cache != nil {
		if len(cache.entries) != 0 {
			entry := cache.entries[0]
			if entry.key.route == key.route && entry.key.inbound == inboundTag && entry.key.outbound == outboundTag {
				return entry.value
			}
		}
		if cache.index != nil {
			if value, found := cache.index[key]; found {
				return value
			}
		} else {
			for _, entry := range cache.entries[1:] {
				if entry.key.route == key.route && entry.key.inbound == inboundTag && entry.key.outbound == outboundTag {
					return entry.value
				}
			}
		}
	}
	separator := " >> "
	switch route {
	case 1:
		separator = " ==> "
	case 2:
		separator = " -> "
	}
	formatted := inboundTag + separator + outboundTag
	for {
		current := d.detourCache.Load()
		if current != nil {
			if len(current.entries) != 0 {
				entry := current.entries[0]
				if entry.key.route == key.route && entry.key.inbound == inboundTag && entry.key.outbound == outboundTag {
					return entry.value
				}
			}
			if current.index != nil {
				if value, found := current.index[key]; found {
					return value
				}
			} else {
				for _, entry := range current.entries[1:] {
					if entry.key.route == key.route && entry.key.inbound == inboundTag && entry.key.outbound == outboundTag {
						return entry.value
					}
				}
			}
		}
		entryCount := 0
		if current != nil {
			entryCount = len(current.entries)
		}
		next := &detourCache{entries: make([]detourCacheEntry, entryCount+1)}
		if current != nil {
			copy(next.entries, current.entries)
		}
		next.entries[entryCount] = detourCacheEntry{key: key, value: formatted}
		if entryCount+1 >= detourIndexThreshold {
			next.index = make(map[detourCacheKey]string, entryCount)
			if current != nil && current.index != nil {
				for currentKey, value := range current.index {
					next.index[currentKey] = value
				}
			} else if current != nil {
				for _, entry := range current.entries[1:] {
					next.index[entry.key] = entry.value
				}
			}
			next.index[key] = formatted
		}
		if d.detourCache.CompareAndSwap(current, next) {
			return formatted
		}
	}
}

// Init initializes DefaultDispatcher.
func (d *DefaultDispatcher) Init(om outbound.Manager, r *router.Router, pm *policy.Instance, sm *stats.Instance, fakeDNS dns.FakeDNSEngine) {
	var source routeSource
	if r != nil {
		source = r
	}
	d.init(om, source, pm, sm, fakeDNS)
}

// init takes the router as a routeSource, so that tests can give their own.
func (d *DefaultDispatcher) init(om outbound.Manager, source routeSource, pm *policy.Instance, sm *stats.Instance, fakeDNS dns.FakeDNSEngine) {
	d.ohm = om
	d.router = source
	d.routePicker, _ = source.(routeTagPicker)
	d.sniffingRequirement, _ = source.(sniffingAttributeRequirement)
	d.policy = pm
	d.stats = sm
	d.fdns = fakeDNS
	d.snifferTemplate = newSniffer(context.Background(), fakeDNS)
	d.presenceProvider = newDefaultPresenceProvider(newPresenceTracker(pm, sm))
}

func (d *DefaultDispatcher) PresenceProvider() session.PresenceProvider {
	return d.presenceProvider
}

// Start implements common.Runnable.
func (*DefaultDispatcher) Start() error {
	return nil
}

// Close implements common.Closable.
func (*DefaultDispatcher) Close() error { return nil }

func (d *DefaultDispatcher) getLink(ctx context.Context) (*buf.Link, *buf.Link) {
	return d.getLinkWithInbound(ctx, session.InboundFromContext(ctx))
}

func (d *DefaultDispatcher) getLinkWithInbound(ctx context.Context, sessionInbound *session.Inbound) (*buf.Link, *buf.Link) {
	opt := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opt...)
	downlinkReader, downlinkWriter := pipe.New(opt...)

	inboundLink := &buf.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	outboundLink := &buf.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	if user != nil && len(user.Email) > 0 {
		p := d.policy.ForLevel(user.Level)
		if p.Stats.UserUplink {
			name := "user>>>" + user.Email + ">>>traffic>>>uplink"
			if c, _ := d.stats.GetOrRegisterCounter(name); c != nil {
				inboundLink.Writer = &buf.SizeStatWriter{
					Counter: c,
					Writer:  inboundLink.Writer,
				}
			}
		}
		if p.Stats.UserDownlink {
			name := "user>>>" + user.Email + ">>>traffic>>>downlink"
			if c, _ := d.stats.GetOrRegisterCounter(name); c != nil {
				outboundLink.Writer = &buf.SizeStatWriter{
					Counter: c,
					Writer:  outboundLink.Writer,
				}
			}
		}

	}

	return inboundLink, outboundLink
}

func WrapLink(ctx context.Context, policyManager *policy.Instance, statsManager *stats.Instance, link *buf.Link) *buf.Link {
	return wrapLink(ctx, policyManager, statsManager, link, true)
}

func wrapLink(ctx context.Context, policyManager *policy.Instance, statsManager *stats.Instance, link *buf.Link, needTimeout bool) *buf.Link {
	return wrapLinkWithInbound(ctx, policyManager, statsManager, link, needTimeout, session.InboundFromContext(ctx))
}

func wrapLinkWithInbound(ctx context.Context, policyManager *policy.Instance, statsManager *stats.Instance, link *buf.Link, needTimeout bool, sessionInbound *session.Inbound) *buf.Link {
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	var uplinkCounter stats.Counter

	if user != nil && len(user.Email) > 0 {
		p := policyManager.ForLevel(user.Level)
		if p.Stats.UserUplink {
			name := "user>>>" + user.Email + ">>>traffic>>>uplink"
			uplinkCounter, _ = statsManager.GetOrRegisterCounter(name)
		}
		if p.Stats.UserDownlink {
			name := "user>>>" + user.Email + ">>>traffic>>>downlink"
			if c, _ := statsManager.GetOrRegisterCounter(name); c != nil {
				link.Writer = &buf.SizeStatWriter{
					Counter: c,
					Writer:  link.Writer,
				}
			}
		}
	}

	if reader, ok := link.Reader.(nativeReader); ok {
		reader.SetUplinkCounter(uplinkCounter)
	} else if needTimeout || uplinkCounter != nil {
		link.Reader = &buf.TimeoutWrapperReader{Reader: link.Reader, Counter: uplinkCounter}
	}
	return link
}

func (d *DefaultDispatcher) shouldOverride(ctx context.Context, result SniffResult, request session.SniffingRequest, destination net.Destination) (string, bool) {
	protocolString, domain := "", ""
	simpleResult, simple := result.(simpleNormalizedSniffResult)
	if simple {
		protocolString, domain = simpleResult.NormalizedProtocolDomain()
	} else {
		domain = result.Domain()
	}
	if domain == "" {
		return "", false
	}
	if request.ExcludeForDomain != nil {
		normalizedDomain := domain
		if !simple {
			if normalized, ok := result.(snifferNormalizedDomain); !ok || !normalized.DomainNormalized() {
				normalizedDomain = strings.ToLower(domain)
			}
		}
		if request.ExcludeForDomain.MatchAny(normalizedDomain) {
			return domain, false
		}
	}
	if request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		return domain, false
	}
	if !simple {
		protocolString = result.Protocol()
		if resComp, ok := result.(SnifferResultComposite); ok {
			protocolString = resComp.ProtocolForDomainResult()
		}
	}
	var resultSubset SnifferIsProtoSubsetOf
	hasResultSubset := false
	if !simple {
		resultSubset, hasResultSubset = result.(SnifferIsProtoSubsetOf)
	}
	if simple {
		switch protocolString {
		case "http1", "http2":
			if request.OverrideProtocolMask&session.SniffingOverrideHTTP != 0 {
				return domain, true
			}
		case "tls":
			if request.OverrideProtocolMask&session.SniffingOverrideTLS != 0 {
				return domain, true
			}
		}
	}
	for _, p := range request.OverrideDestinationForProtocol {
		if strings.HasPrefix(protocolString, p) || strings.HasPrefix(p, protocolString) {
			return domain, true
		}
		if p == "fakedns" && protocolString != "bittorrent" {
			if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(destination.Address) {
				errors.LogInfo(ctx, "Using sniffer ", protocolString, " since the fake DNS missed")
				return domain, true
			}
		}
		if hasResultSubset {
			if resultSubset.IsProtoSubsetOf(p) {
				return domain, true
			}
		}
	}

	return domain, false
}

// Dispatch implements routing.Dispatcher.
func (d *DefaultDispatcher) Dispatch(ctx context.Context, destination net.Destination) (*buf.Link, error) {
	if !destination.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	sessionInbound, outbounds, content, routingLink := session.ConnectionMetadataFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
		routingLink = nil
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
		routingLink = nil
	}
	d.configureSniffingAttributes(content)

	sniffingRequest := content.SniffingRequest
	inbound, outbound := d.getLinkWithInbound(ctx, sessionInbound)
	presenceScope, presence := d.directPresence(ctx)
	if !sniffingRequest.Enabled {
		go d.routedDispatch(ctx, outbound, destination, ob, content, routingLink, presenceScope, presence)
	} else {
		go func() {
			cReader := newCachedReader(outbound.Reader.(*pipe.Reader))
			outbound.Reader = cReader
			result, err := sniff(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network, d.connectionSniffer(ctx))
			if err == nil {
				content.Protocol = result.Protocol()
				domain, override := d.shouldOverride(ctx, result, sniffingRequest, destination)
				if override {
					errors.LogInfo(ctx, "sniffed domain: ", domain)
					destination.Address = net.ParseAddress(domain)
					protocol := result.Protocol()
					if resComp, ok := result.(SnifferResultComposite); ok {
						protocol = resComp.ProtocolForDomainResult()
					}
					isFakeIP := false
					if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
						isFakeIP = true
					}
					if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
						ob.RouteTarget = destination
					} else {
						ob.Target = destination
					}
				}
			}
			d.routedDispatch(ctx, outbound, destination, ob, content, routingLink, presenceScope, presence)
		}()
	}
	return inbound, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *DefaultDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *buf.Link) error {
	if !destination.IsValid() {
		return errors.New("Dispatcher: Invalid destination.")
	}
	sessionInbound, outbounds, content, routingLink := session.ConnectionMetadataFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
		routingLink = nil
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
		routingLink = nil
	}
	d.configureSniffingAttributes(content)
	sniffingRequest := content.SniffingRequest
	outbound = wrapLinkWithInbound(ctx, d.policy, d.stats, outbound, sniffingRequest.Enabled, sessionInbound)
	presenceScope, presence := d.directPresence(ctx)
	if !sniffingRequest.Enabled {
		d.routedDispatch(ctx, outbound, destination, ob, content, routingLink, presenceScope, presence)
	} else {
		cReader := newCachedReader(outbound.Reader.(buf.TimeoutReader))
		outbound.Reader = cReader
		result, err := sniff(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network, d.connectionSniffer(ctx))
		if err == nil {
			content.Protocol = result.Protocol()
			domain, override := d.shouldOverride(ctx, result, sniffingRequest, destination)
			if override {
				errors.LogInfo(ctx, "sniffed domain: ", domain)
				destination.Address = net.ParseAddress(domain)
				protocol := result.Protocol()
				if resComp, ok := result.(SnifferResultComposite); ok {
					protocol = resComp.ProtocolForDomainResult()
				}
				isFakeIP := false
				if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
					isFakeIP = true
				}
				if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
					ob.RouteTarget = destination
				} else {
					ob.Target = destination
				}
			}
		}
		d.routedDispatch(ctx, outbound, destination, ob, content, routingLink, presenceScope, presence)
	}

	return nil
}

func sniffer(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network) (SniffResult, error) {
	return sniff(ctx, cReader, metadataOnly, network, newSniffer(ctx, nil))
}

func sniff(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network, sniffer Sniffer) (SniffResult, error) {
	metaresult, metadataErr := sniffer.SniffMetadata(ctx)

	if metadataOnly {
		return metaresult, metadataErr
	}

	contentResult, contentErr := func() (SniffResult, error) {
		cacheDeadline := 200 * time.Millisecond
		totalAttempt := 0
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
				cachingStartingTimeStamp := time.Now()
				payloadBytes, err := cReader.Cache(cacheDeadline)
				if err != nil {
					return nil, err
				}

				if len(payloadBytes) != 0 {
					var datagrams [][]byte
					if network == net.Network_UDP {
						datagrams = cReader.Datagrams()
					}
					result, err := sniffer.SniffDatagrams(ctx, payloadBytes, datagrams, network)
					switch err {
					case common.ErrNoClue: // No Clue: protocol not matches, and sniffer cannot determine whether there will be a match or not
						totalAttempt++
					case protocol.ErrProtoNeedMoreData: // Protocol Need More Data: protocol matches, but need more data to complete sniffing
						// in this case, do not add totalAttempt(allow to read until timeout)
						// unless the sniffer has seen all it ever can.
						if cReader.holdsMoreThan(payloadBytes) {
							return nil, errSniffingPastView
						}
					default:
						return result, err
					}
				} else {
					totalAttempt++
				}
				cacheDeadline -= time.Since(cachingStartingTimeStamp)
				if totalAttempt >= 2 || cacheDeadline <= 0 {
					return nil, errSniffingTimeout
				}
			}
		}
	}()
	if contentErr != nil && metadataErr == nil {
		return metaresult, nil
	}
	if contentErr == nil && metadataErr == nil {
		return CompositeResult(metaresult, contentResult), nil
	}
	return contentResult, contentErr
}

func (d *DefaultDispatcher) directPresence(ctx context.Context) (session.PresenceScope, session.PresenceReservation) {
	if session.PresenceModeFromContext(ctx) != session.PresenceModeContext || d.presenceProvider == nil {
		return session.PresenceScope{}, nil
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || !d.policy.ForLevel(inbound.User.Level).Stats.UserOnline {
		return session.PresenceScope{}, nil
	}
	scope := d.presenceProvider.SnapshotPresence(ctx)
	return scope, scope.Prepare()
}

func (d *DefaultDispatcher) routedDispatch(ctx context.Context, link *buf.Link, destination net.Destination, ob *session.Outbound, content *session.Content, routingLink routing.Context, presenceScope session.PresenceScope, presence session.PresenceReservation) {
	accepted := false
	if presence != nil {
		defer func() {
			if !accepted {
				presence.Abort()
			}
		}()
	}
	var handler outbound.Handler

	if routingLink == nil {
		routingLink = routing_session.AsRoutingContext(ctx)
	}
	inTag := routingLink.GetInboundTag()
	isPickRoute := 0
	if forcedOutboundTag := session.TakeForcedOutboundTagFromContent(content); forcedOutboundTag != "" {
		if h := d.ohm.GetHandler(forcedOutboundTag); h != nil {
			isPickRoute = 1
			if log.ShouldLog(log.Severity_Info) {
				errors.LogInfo(ctx, "taking platform initialized detour [", forcedOutboundTag, "] for [", destination, "]")
			}
			handler = h
		} else {
			errors.LogError(ctx, "non existing tag for platform initialized detour: ", forcedOutboundTag)
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
	} else if d.router != nil {
		var outTag, ruleTag string
		var err error
		picker := d.routePicker
		if picker == nil {
			picker, _ = d.router.(routeTagPicker)
		}
		if picker != nil {
			outTag, ruleTag, err = picker.PickRouteTag(routingLink)
		} else {
			var route routing.Route
			route, err = d.router.PickRoute(routingLink)
			if err == nil {
				outTag = route.GetOutboundTag()
				ruleTag = route.GetRuleTag()
			}
		}
		if err == nil {
			if h := d.ohm.GetHandler(outTag); h != nil {
				isPickRoute = 2
				if ruleTag == "" {
					if log.ShouldLog(log.Severity_Info) {
						errors.LogInfo(ctx, "taking detour [", outTag, "] for [", destination, "]")
					}
				} else {
					if log.ShouldLog(log.Severity_Info) {
						errors.LogInfo(ctx, "Hit route rule: [", ruleTag, "] so taking detour [", outTag, "] for [", destination, "]")
					}
				}
				handler = h
			} else {
				errors.LogWarning(ctx, "non existing outTag: ", outTag)
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return // DO NOT CHANGE: the traffic shouldn't be processed by default outbound if the specified outbound tag doesn't exist (yet), e.g., VLESS Reverse Proxy
			}
		} else {
			if err != common.ErrNoClue {
				errors.LogErrorInner(ctx, err, "failed to pick route for ", destination)
			}
			if log.ShouldLog(log.Severity_Info) {
				errors.LogInfo(ctx, "default route for ", destination)
			}
		}
	}

	if handler == nil {
		handler = d.ohm.GetDefaultHandler()
	}

	if handler == nil {
		errors.LogInfo(ctx, "default outbound handler not exist")
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}

	if claimant, ok := handler.(session.PresenceClaimant); ok && claimant.ClaimsPresence(ctx) {
		if presence != nil {
			presence.Abort()
			presence = nil
		}
		if presenceScope.Subject().Email == "" && d.presenceProvider != nil {
			presenceScope = d.presenceProvider.SnapshotPresence(ctx)
		}
		ctx = session.ContextWithPresenceMode(session.ContextWithPresenceScope(ctx, presenceScope), session.PresenceModeUntracked)
	}

	handlerTag := handler.Tag()
	ob.Tag = handlerTag
	if accessMessage := session.AccessMessageFromContext(ctx); accessMessage != nil {
		accessRecord := *accessMessage
		accessRecord.To = nil
		accessRecord.ToString = ""
		accessRecord.Target = log.AccessTarget{
			Network: destination.Network.SystemString(),
			Address: destination.Address,
			Port:    destination.Port.Value(),
		}
		accessRecord.HasTarget = true
		accessRecord.Component = "app/dispatcher"
		accessRecord.Inbound = inTag
		accessRecord.Outbound = handlerTag
		if tag := handlerTag; tag != "" {
			accessRecord.Detour = d.detour(inTag, tag, isPickRoute)
		}
		log.Record(&accessRecord)
	}

	if presence != nil {
		lease := presence.Activate()
		context.AfterFunc(ctx, lease.Close)
	}
	accepted = true
	handler.Dispatch(ctx, link)
}
