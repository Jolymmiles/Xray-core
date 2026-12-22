package dispatcher

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// routedFlow is what an outbound was given: its own tag, and the flow's
// target and sniffed protocol.
type routedFlow struct{ tag, target, protocol string }

// flowRecorder is an outbound that reports each flow it is given and ends it.
type flowRecorder struct {
	tag   string
	flows chan<- routedFlow
}

func (h *flowRecorder) Start() error                         { return nil }
func (h *flowRecorder) Close() error                         { return nil }
func (h *flowRecorder) Tag() string                          { return h.tag }
func (h *flowRecorder) SenderSettings() *serial.TypedMessage { return nil }
func (h *flowRecorder) ProxySettings() *serial.TypedMessage  { return nil }
func (h *flowRecorder) Dispatch(ctx context.Context, link *buf.Link) {
	outbounds := session.OutboundsFromContext(ctx)
	h.flows <- routedFlow{
		tag:      h.tag,
		target:   outbounds[len(outbounds)-1].Target.Address.String(),
		protocol: session.ContentFromContext(ctx).Protocol,
	}
	common.Interrupt(link.Reader)
	common.Close(link.Writer)
}

// taggedOutbounds has an outbound for each tag; the default one is "direct".
type taggedOutbounds struct {
	fixedOutboundManager
	flows chan<- routedFlow
}

func (m *taggedOutbounds) GetHandler(tag string) outbound.Handler {
	return &flowRecorder{tag: tag, flows: m.flows}
}
func (m *taggedOutbounds) GetDefaultHandler() outbound.Handler { return m.GetHandler("direct") }

// contextDNS answers every name with one address, unless the lookup's context
// has ended, as the DNS client does.
type contextDNS struct{ address net.IP }

func (c contextDNS) LookupIP(ctx context.Context, _ string, _ dns.IPOption) ([]net.IP, uint32, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	return []net.IP{c.address}, 60, nil
}

// dispatchMovedFlow sends datagrams, each on a Mux.Cool connection of its
// own, as one XUDP flow of one user to target, and has d dispatch the flow
// once the connection that opened it has closed. It returns what the outbound
// was given.
func dispatchMovedFlow(t *testing.T, d *DefaultDispatcher, flows <-chan routedFlow, sniffing session.SniffingRequest, target net.Destination, datagrams [][]byte) routedFlow {
	t.Helper()
	account, err := (&vless.Account{Id: "d15b7a7c-9a1f-4f0e-9d0c-0c1a8a3f7f10"}).AsAccount()
	common.Must(err)
	var globalID [8]byte
	common.Must2(rand.Read(globalID[:]))
	moved := make(chan struct{})
	dispatched := make(chan error, 1)
	// send returns a function that closes the connection it used.
	send := func(datagram []byte) func() {
		ctx, cancel := context.WithCancel(context.Background())
		ctx = session.ContextWithInbound(ctx, &session.Inbound{
			Tag:  "vless-in",
			User: &protocol.MemoryUser{Account: account},
		})
		ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: sniffing})
		uplink, toServer := pipe.New(pipe.WithoutSizeLimit())
		worker := multiplex.NewServerWorker(ctx, func(ctx context.Context, dest net.Destination, link *buf.Link) error {
			<-moved
			err := d.DispatchLink(ctx, dest, link)
			dispatched <- err
			return err
		}, &buf.Link{Reader: uplink, Writer: buf.Discard})
		closeConnection := func() {
			// The inbound ends the connection's context after its worker.
			worker.Close()
			<-worker.WaitClosed()
			cancel()
		}
		t.Cleanup(closeConnection)
		packet := buf.FromBytes(datagram)
		packet.UDP = &target
		common.Must(xudp.NewPacketWriter(toServer, target, globalID).WriteMultiBuffer(buf.MultiBuffer{packet}))
		// The session opens once the flow has taken its datagram.
		for deadline := time.Now().Add(5 * time.Second); worker.ActiveConnections() != 1; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the flow did not take a datagram")
			}
		}
		return closeConnection
	}
	send(datagrams[0])()
	for _, datagram := range datagrams[1:] {
		send(datagram)
	}
	close(moved)
	select {
	case flow := <-flows:
		if err := <-dispatched; err != nil {
			t.Fatal(err)
		}
		return flow
	case <-time.After(5 * time.Second):
		t.Fatal("the flow reached no outbound")
		return routedFlow{}
	}
}

// An XUDP flow outlives the connection that opened it: its client can move it
// to another. It is sniffed also when the first connection has closed by
// then, and with what it got on both.
func TestXUDPFlowIsSniffedAfterItsConnectionClosed(t *testing.T) {
	sniffing := session.SniffingRequest{Enabled: true, OverrideDestinationForProtocol: []string{"quic"}}
	for name, test := range map[string]struct {
		datagrams [][]byte
		domain    string
	}{
		"ClientHello on the closed connection":   {readQUICCorpus(t, "quic-ngtcp2-1.11", 1), "ngtcp2.sniff.test"},
		"ClientHello split over two connections": {readQUICCorpus(t, "quic-chrome153", 2), "chrome.sniff.test"},
	} {
		t.Run(name, func(t *testing.T) {
			flows := make(chan routedFlow, 1)
			d := new(DefaultDispatcher)
			d.Init(&taggedOutbounds{flows: flows}, nil, new(policy.Instance), new(stats.Instance), nil)
			target := net.UDPDestination(net.ParseAddress("198.51.100.10"), 443)
			got := dispatchMovedFlow(t, d, flows, sniffing, target, test.datagrams)
			if want := (routedFlow{"direct", test.domain, "quic"}); got != want {
				t.Fatalf("the outbound got %+v, want %+v", got, want)
			}
		})
	}
}

// Closing the connection that opened an XUDP flow must not take the flow past
// an IP rule: the router still resolves its domain for the rule.
func TestXUDPFlowMeetsIPRulesAfterItsConnectionClosed(t *testing.T) {
	for _, strategy := range []router.Config_DomainStrategy{router.Config_IpIfNonMatch, router.Config_IpOnDemand} {
		t.Run(strategy.String(), func(t *testing.T) {
			flows := make(chan routedFlow, 1)
			outbounds := &taggedOutbounds{flows: flows}
			r := new(router.Router)
			common.Must(r.Init(context.Background(), &router.Config{
				DomainStrategy: strategy,
				Rule: []*router.RoutingRule{{
					TargetTag: &router.RoutingRule_Tag{Tag: "block"},
					Ip: []*geodata.IPRule{{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{
						Cidr: &geodata.CIDR{Ip: []byte{203, 0, 113, 0}, Prefix: 24},
					}}}},
				}},
			}, contextDNS{net.ParseAddress("203.0.113.5").IP()}, outbounds, nil))
			d := new(DefaultDispatcher)
			d.Init(outbounds, r, new(policy.Instance), new(stats.Instance), nil)
			target := net.UDPDestination(net.DomainAddress("blocked.example"), 443)
			got := dispatchMovedFlow(t, d, flows, session.SniffingRequest{}, target, [][]byte{[]byte("a")})
			if got.tag != "block" {
				t.Fatalf("the flow went out through %q, want the outbound of the IP rule", got.tag)
			}
		})
	}
}
