package dispatcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// portRouter routes by the port of the target, and to nothing otherwise.
type portRouter struct {
	routeTagPicker
	tags  map[net.Port]string
	err   error // for a port without a tag
	asked []string
	// running are those of asked that were asked for a session that has its route
	running []string
}

func (r *portRouter) PickRouteTag(ctx routing.Context) (string, string, error) {
	target := ctx.GetTargetDomain()
	if ips := ctx.GetTargetIPs(); target == "" && len(ips) == 1 {
		target = ips[0].String()
	}
	r.asked = append(r.asked, fmt.Sprintf("%s:%d %s %s %s %s", target, ctx.GetTargetPort(), ctx.GetNetwork().SystemString(), ctx.GetInboundTag(), ctx.GetUser(), ctx.GetProtocol()))
	if view, ok := ctx.(*routing_session.Context); ok && view.Running {
		r.running = append(r.running, r.asked[len(r.asked)-1])
	}
	if tag, ok := r.tags[ctx.GetTargetPort()]; ok {
		return tag, "", nil
	}
	return "", "", r.err
}

func (r *portRouter) PickRoute(routing.Context) (routing.Route, error) {
	return nil, errors.New("not used")
}

// blockingOutbound is an outbound that takes traffic only to drop it.
type blockingOutbound struct{ captureOutbound }

func (*blockingOutbound) BlocksAll() bool { return true }

type portOutbounds struct {
	outbound.Manager
	handlers map[string]outbound.Handler
	fallback outbound.Handler
}

func (m *portOutbounds) GetHandler(tag string) outbound.Handler {
	if h, ok := m.handlers[tag]; ok {
		return h
	}
	return nil
}

func (m *portOutbounds) GetDefaultHandler() outbound.Handler { return m.fallback }

// datagramSource hands on the batches and then the end.
type datagramSource struct {
	batches     []buf.MultiBuffer
	end         error
	interrupted bool
}

func (r *datagramSource) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(r.batches) == 0 {
		return nil, r.end
	}
	mb := r.batches[0]
	r.batches = r.batches[1:]
	return mb, nil
}

func (r *datagramSource) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return r.ReadMultiBuffer()
}

func (r *datagramSource) Interrupt() { r.interrupted = true }

func datagramTo(target string) *buf.Buffer {
	b := buf.New()
	b.WriteString(target)
	if target != "" {
		dest, err := net.ParseDestination("udp:" + target)
		common.Must(err)
		b.SetUDPDestination(dest)
	}
	return b
}

func datagramsTo(targets ...string) buf.MultiBuffer {
	mb := make(buf.MultiBuffer, 0, len(targets))
	for _, target := range targets {
		mb = append(mb, datagramTo(target))
	}
	return mb
}

// The route of a UDP session is picked for its first datagram, and one that
// goes elsewhere is not to pass a rule that blocks its destination.
func TestUDPSessionKeepsToBlockRules(t *testing.T) {
	const first = "192.0.2.1:1000"
	for _, tt := range []struct {
		name      string
		tags      map[net.Port]string
		routeErr  error
		blockRest bool // the default outbound blocks
		batches   [][]string
		want      []string
	}{
		{
			"blocked port",
			map[net.Port]string{29999: "block"},
			common.ErrNoClue, false,
			[][]string{{first}, {"192.0.2.1:29999"}, {"192.0.2.1:29999", "192.0.2.1:1001", "192.0.2.2:29999"}, {""}},
			[]string{first, "192.0.2.1:1001", ""},
		},
		{
			"domain and IPv6",
			map[net.Port]string{29999: "block"},
			common.ErrNoClue, false,
			[][]string{{first, "blocked.example:29999", "[2001:db8::1]:29999", "blocked.example:1000", "[2001:db8::1]:1000"}},
			[]string{first, "blocked.example:1000", "[2001:db8::1]:1000"},
		},
		{ // as for a session that starts there
			"no such outbound",
			map[net.Port]string{29999: "missing"},
			common.ErrNoClue, false,
			[][]string{{first, "192.0.2.1:29999"}},
			[]string{first},
		},
		{
			"all is blocked but one port",
			map[net.Port]string{1000: "direct"},
			common.ErrNoClue, true,
			[][]string{{first, "192.0.2.9:1000", "192.0.2.1:1001"}},
			[]string{first, "192.0.2.9:1000"},
		},
		{ // a session keeps its outbound
			"other outbound",
			map[net.Port]string{1000: "direct", 1001: "other"},
			common.ErrNoClue, false,
			[][]string{{first, "192.0.2.1:1001"}},
			[]string{first, "192.0.2.1:1001"},
		},
		{
			"router fails", nil, errors.New("lookup failed"), false,
			[][]string{{first, "192.0.2.1:1001"}},
			[]string{first, "192.0.2.1:1001"},
		},
	} {
		for _, timeout := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, read with a timeout %v", tt.name, timeout), func(t *testing.T) {
				direct := new(captureOutbound)
				manager := &portOutbounds{handlers: map[string]outbound.Handler{"direct": direct, "other": new(captureOutbound), "block": new(blockingOutbound)}, fallback: direct}
				if tt.blockRest {
					manager.fallback = new(blockingOutbound)
				}
				d := new(DefaultDispatcher)
				d.init(manager, &portRouter{tags: tt.tags, err: tt.routeErr}, &policy.Instance{}, nil, nil)
				source := &datagramSource{end: io.EOF}
				for _, batch := range tt.batches {
					source.batches = append(source.batches, datagramsTo(batch...))
				}
				destination, err := net.ParseDestination("udp:" + first)
				common.Must(err)
				if err := d.DispatchLink(context.Background(), destination, &buf.Link{Reader: source, Writer: buf.Discard}); err != nil {
					t.Fatal(err)
				}
				var got []string
				for {
					var mb buf.MultiBuffer
					if timeout {
						mb, err = direct.reader.(buf.TimeoutReader).ReadMultiBufferTimeout(time.Second)
					} else {
						mb, err = direct.reader.ReadMultiBuffer()
					}
					if err == nil && mb.IsEmpty() && len(mb) == 0 {
						t.Fatal("a read of nothing")
					}
					for _, b := range mb {
						got = append(got, b.String())
					}
					buf.ReleaseMulti(mb)
					if err != nil {
						break
					}
				}
				if err != io.EOF {
					t.Errorf("the session ended with %v", err)
				}
				if !slices.Equal(got, tt.want) {
					t.Errorf("passed %q, want %q", got, tt.want)
				}
				common.Interrupt(direct.reader)
				if !source.interrupted {
					t.Error("the reader below was not interrupted")
				}
			})
		}
	}
}

// Every destination is asked about once, as part of the session: with what was
// sniffed of it, so that a rule that lets one protocol through goes on doing so.
func TestUDPSessionAsksOncePerDestination(t *testing.T) {
	router := &portRouter{tags: map[net.Port]string{29999: "block"}, err: common.ErrNoClue}
	direct := new(captureOutbound)
	d := new(DefaultDispatcher)
	d.init(&portOutbounds{handlers: map[string]outbound.Handler{"block": new(blockingOutbound)}, fallback: direct}, router, &policy.Instance{}, nil, nil)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "in"})
	ctx = session.ContextWithContent(ctx, &session.Content{Protocol: "stun"})
	source := &datagramSource{end: io.EOF}
	for range 3 {
		source.batches = append(source.batches, datagramsTo("192.0.2.1:1000", "192.0.2.1:29999", "192.0.2.1:1000", "a.example:5"))
	}
	if err := d.DispatchLink(ctx, net.UDPDestination(net.ParseAddress("192.0.2.1"), 1000), &buf.Link{Reader: source, Writer: buf.Discard}); err != nil {
		t.Fatal(err)
	}
	for {
		mb, err := direct.reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		if err != nil {
			break
		}
	}
	want := []string{"192.0.2.1:1000 udp in  stun", "192.0.2.1:29999 udp in  stun", "a.example:5 udp in  stun"}
	if !slices.Equal(router.asked, want) {
		t.Errorf("the router was asked %q, want %q", router.asked, want)
	}
	// a webhook tells of the first only, see TestWebhookTellsOfASessionOnce
	if !slices.Equal(router.running, want[1:]) {
		t.Errorf("asked for a running session: %q, want %q", router.running, want[1:])
	}
}

// Decisions are kept for a bounded number of destinations.
func TestUDPSessionBoundsItsDecisions(t *testing.T) {
	direct := new(captureOutbound)
	d := new(DefaultDispatcher)
	d.init(&portOutbounds{fallback: direct}, &portRouter{err: common.ErrNoClue}, &policy.Instance{}, nil, nil)
	source := &datagramSource{end: io.EOF}
	for i := range 4 * maxUDPDecisions {
		source.batches = append(source.batches, datagramsTo(fmt.Sprintf("192.0.2.1:%d", i+1)))
	}
	if err := d.DispatchLink(context.Background(), net.UDPDestination(net.ParseAddress("192.0.2.1"), 1), &buf.Link{Reader: source, Writer: buf.Discard}); err != nil {
		t.Fatal(err)
	}
	for range 4 * maxUDPDecisions {
		mb, err := direct.reader.ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		buf.ReleaseMulti(mb)
	}
	if n := len(direct.reader.(*udpBlockTimeoutReader).passes); n > maxUDPDecisions {
		t.Errorf("%d decisions are kept, more than %d", n, maxUDPDecisions)
	}
}

// BenchmarkUDPSessionBlockRules reads a datagram of a session, to the same
// destination as the last or in turn to 16.
func BenchmarkUDPSessionBlockRules(b *testing.B) {
	for _, targets := range []int{1, 16} {
		b.Run(fmt.Sprint(targets), func(b *testing.B) {
			direct := new(captureOutbound)
			d := new(DefaultDispatcher)
			d.init(&portOutbounds{fallback: direct}, &portRouter{err: common.ErrNoClue}, &policy.Instance{}, nil, nil)
			source := &repeatedDatagrams{}
			for i := range targets {
				source.batches = append(source.batches, datagramsTo(fmt.Sprintf("192.0.2.%d:1", i+1)))
			}
			if err := d.DispatchLink(context.Background(), net.UDPDestination(net.ParseAddress("192.0.2.1"), 1), &buf.Link{Reader: source, Writer: buf.Discard}); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if mb, err := direct.reader.ReadMultiBuffer(); err != nil || len(mb) != 1 {
					b.Fatal(len(mb), err)
				}
			}
		})
	}
}

// repeatedDatagrams hands on its batches in turn and keeps them.
type repeatedDatagrams struct {
	batches []buf.MultiBuffer
	next    int
}

func (r *repeatedDatagrams) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.batches[r.next%len(r.batches)]
	r.next++
	return mb, nil
}

// targetRouter routes "address:port" to a tag, and to nothing otherwise.
type targetRouter struct {
	routeTagPicker
	tags map[string]string
}

func (r targetRouter) PickRouteTag(ctx routing.Context) (string, string, error) {
	target := ctx.GetTargetDomain()
	if ips := ctx.GetTargetIPs(); target == "" && len(ips) == 1 {
		target = ips[0].String()
	}
	if tag, ok := r.tags[fmt.Sprintf("%s:%d", target, ctx.GetTargetPort())]; ok {
		return tag, "", nil
	}
	return "", "", common.ErrNoClue
}

func (targetRouter) PickRoute(routing.Context) (routing.Route, error) {
	return nil, errors.New("not used")
}

func udpDestination(target string) net.Destination {
	destination, err := net.ParseDestination("udp:" + target)
	common.Must(err)
	return destination
}

// passUDP reads the datagrams of a session to targets and returns the targets of
// those that pass.
func passUDP(t *testing.T, ob *session.Outbound, tags map[string]string, fallback outbound.Handler, targets ...string) []string {
	t.Helper()
	d := new(DefaultDispatcher)
	d.init(&portOutbounds{handlers: map[string]outbound.Handler{"direct": new(captureOutbound), "block": new(blockingOutbound)}, fallback: fallback}, targetRouter{tags: tags}, &policy.Instance{}, nil, nil)
	source := &datagramSource{end: io.EOF}
	for _, target := range targets {
		source.batches = append(source.batches, datagramsTo(target))
	}
	reader := d.blockUDPTargets(context.Background(), source, ob, new(session.Content))
	var passed []string
	for {
		mb, err := reader.ReadMultiBuffer()
		for _, b := range mb {
			passed = append(passed, b.String())
		}
		buf.ReleaseMulti(mb)
		if err != nil {
			return passed
		}
	}
}

// The outbound sends what goes to the address of the first datagram to the
// domain that sniffing put in its place, on any port.
func TestUDPSessionIsJudgedByWhereItsDatagramsGo(t *testing.T) {
	const address, domain = "192.0.2.1", "sniffed.example"
	replaced := &session.Outbound{OriginalTarget: udpDestination(address + ":443"), Target: udpDestination(domain + ":443")}
	routeOnly := &session.Outbound{OriginalTarget: udpDestination(address + ":443"), Target: udpDestination(address + ":443"), RouteTarget: udpDestination(domain + ":443")}
	for _, tt := range []struct {
		name     string
		ob       *session.Outbound
		tags     map[string]string
		fallback outbound.Handler
		targets  []string
		want     []string
	}{
		{
			"the domain is blocked on another port", replaced,
			map[string]string{domain + ":1001": "block"},
			new(captureOutbound),
			[]string{address + ":443", address + ":1001", address + ":1002", domain + ":1001"},
			[]string{address + ":443", address + ":1002"},
		},
		{
			"only the domain is allowed", replaced,
			map[string]string{domain + ":443": "direct", domain + ":1001": "direct"},
			new(blockingOutbound),
			[]string{address + ":443", address + ":1001", address + ":1002"},
			[]string{address + ":443", address + ":1001"},
		},
		{
			"the domain was only for the route", routeOnly,
			map[string]string{domain + ":443": "block", domain + ":1001": "block"},
			new(captureOutbound),
			[]string{address + ":443", domain + ":443", address + ":1001"},
			[]string{address + ":443", address + ":1001"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := passUDP(t, tt.ob, tt.tags, tt.fallback, tt.targets...); !slices.Equal(got, tt.want) {
				t.Errorf("passed %q, want %q", got, tt.want)
			}
		})
	}
}

// The first destination was allowed with what was sniffed, which the others are
// not judged by. It passes however many follow.
func TestUDPSessionKeepsItsFirstDestination(t *testing.T) {
	const first = "192.0.2.1:443"
	ob := &session.Outbound{OriginalTarget: udpDestination(first), Target: udpDestination(first), RouteTarget: udpDestination("allowed.example:443")}
	tags, targets := map[string]string{}, []string{first}
	for i := range 4 * maxUDPDecisions {
		other := fmt.Sprintf("192.0.2.2:%d", i+1)
		tags[other] = "direct"
		targets = append(targets, other)
	}
	targets = append(targets, first)
	if got := passUDP(t, ob, tags, new(blockingOutbound), targets...); !slices.Equal(got, targets) {
		t.Errorf("%d of %d datagrams passed, the last to %q", len(got), len(targets), got[len(got)-1])
	}
}

// Without a default outbound a session to where no rule applies is refused.
func TestUDPSessionWithoutADefaultOutbound(t *testing.T) {
	const first = "192.0.2.1:443"
	ob := &session.Outbound{OriginalTarget: udpDestination(first), Target: udpDestination(first)}
	if got := passUDP(t, ob, map[string]string{first: "direct", "192.0.2.2:1": "direct"}, nil, first, "192.0.2.2:2", "192.0.2.2:1"); !slices.Equal(got, []string{first, "192.0.2.2:1"}) {
		t.Errorf("passed %q", got)
	}
}

// A datagram that is dropped may come in a slice that is part of its buffer,
// which another session has as soon as it is released.
func TestUDPSessionLeavesReleasedDatagramsAlone(t *testing.T) {
	blocked := udpDestination("192.0.2.2:1")
	r := &udpBlockReader{passes: map[udpTarget]bool{udpTargetOf(blocked): false}}
	// One side only takes buffers and the other only releases them, so that they
	// go from one to the other.
	datagrams := make(chan buf.MultiBuffer, 64)
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for range 20000 {
				b := buf.New()
				mb := b.SingleMultiBuffer()
				b.SetUDPDestination(blocked)
				if mb[0] != b {
					t.Error("another session lost its datagram")
					return
				}
				datagrams <- mb
			}
		})
	}
	go func() {
		group.Wait()
		close(datagrams)
	}()
	for mb := range datagrams {
		if mb[0] == nil {
			t.Error("another session lost its datagram")
			continue
		}
		if mb, dropped := r.drop(mb); !dropped || len(mb) != 0 {
			t.Fatal("a blocked datagram passed")
		}
	}
}

// waitingDNS answers no lookup before its context or the test ends.
type waitingDNS struct {
	asked   chan struct{}
	testEnd <-chan struct{}
}

func (c waitingDNS) LookupIP(ctx context.Context, _ string, _ dns.IPOption) ([]net.IP, uint32, error) {
	c.asked <- struct{}{}
	select {
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	case <-c.testEnd:
		return nil, 0, errors.New("the test is over")
	}
}

// The end of a session ends the lookup that a new destination waits for, and
// does not pass the datagram whose rules it left unasked.
func TestUDPSessionEndsItsLookup(t *testing.T) {
	for _, strategy := range []router.Config_DomainStrategy{router.Config_IpIfNonMatch, router.Config_IpOnDemand} {
		t.Run(strategy.String(), func(t *testing.T) {
			ipRules, err := geodata.ParseIPRules([]string{"203.0.113.0/24"})
			common.Must(err)
			client := waitingDNS{asked: make(chan struct{}, 1), testEnd: t.Context().Done()}
			r := new(router.Router)
			common.Must(r.Init(context.Background(), &router.Config{
				DomainStrategy: strategy,
				Rule:           []*router.RoutingRule{{TargetTag: &router.RoutingRule_Tag{Tag: "block"}, Ip: ipRules}},
			}, client, nil, nil))
			direct := new(captureOutbound)
			d := new(DefaultDispatcher)
			d.init(&portOutbounds{handlers: map[string]outbound.Handler{"block": new(blockingOutbound)}, fallback: direct}, r, &policy.Instance{}, nil, nil)
			source := &datagramSource{batches: []buf.MultiBuffer{datagramsTo("blocked.example:1000")}, end: io.EOF}
			ctx, end := context.WithCancel(context.Background())
			defer end()
			if err := d.DispatchLink(ctx, udpDestination("192.0.2.1:1000"), &buf.Link{Reader: source, Writer: buf.Discard}); err != nil {
				t.Fatal(err)
			}
			passed, ended := 0, make(chan error, 1)
			go func() {
				for {
					mb, err := direct.reader.ReadMultiBuffer()
					passed += len(mb)
					buf.ReleaseMulti(mb)
					if err != nil {
						ended <- err
						return
					}
				}
			}()
			select {
			case <-client.asked:
			case <-time.After(5 * time.Second):
				t.Fatal("no lookup")
			}
			end()
			select {
			case err := <-ended:
				if err != io.EOF || passed != 0 {
					t.Errorf("%d datagrams passed unasked, and the session ended with %v", passed, err)
				}
			case <-time.After(5 * time.Second):
				t.Error("the lookup outlived the session")
			}
		})
	}
}
