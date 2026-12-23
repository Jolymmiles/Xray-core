package freedom

import (
	"bufio"
	"bytes"
	"context"
	"io"
	stdnet "net"
	"net/http"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func TestUnconditionalBlockFastPath(t *testing.T) {
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		t.Run(network.String(), func(t *testing.T) {
			const reply = "blocked"
			h := new(Handler)
			if err := h.Init(&Config{Firewall: []*FirewallConfig{{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  &Reply{Type: "custom", CustomResponseData: []byte(reply)},
			}}}, nil); err != nil {
				t.Fatal(err)
			}
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				Target: net.Destination{Network: network, Address: net.DomainAddress("blocked.invalid"), Port: 443},
			}})
			var output bytes.Buffer
			link := &buf.Link{
				Reader: buf.NewReader(bytes.NewReader(nil)),
				Writer: &buf.BufferToBytesWriter{Writer: &output},
			}
			// An unconditional block must finish without touching the dialer or resolving the domain.
			if err := h.Process(ctx, link); err != nil {
				t.Fatal(err)
			}
			if output.String() != reply {
				t.Fatalf("reply = %q, want %q", output.String(), reply)
			}
		})
	}
}

// deafReader ignores Interrupt, as the reader of a DispatchLink inbound may,
// and ends with its connection only.
type deafReader struct {
	closed chan struct{}
}

func (r deafReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	<-r.closed
	return nil, io.EOF
}

func TestBlockedConnectionEndsWithItsContext(t *testing.T) {
	reply := &Reply{Type: "custom", CustomResponseData: []byte("blocked")}
	for _, test := range []struct {
		name     string
		reply    *Reply
		cancel   time.Duration // 0 leaves the context alone
		min, max time.Duration
	}{
		{name: "held", min: 30 * time.Second, max: 90 * time.Second},
		{name: "held after the reply", reply: reply, min: 31 * time.Second, max: 91 * time.Second},
		{name: "canceled", cancel: 10 * time.Second, min: 10 * time.Second, max: 10 * time.Second},
		{name: "canceled after the reply", reply: reply, cancel: 10 * time.Second, min: 10 * time.Second, max: 10 * time.Second},
		{name: "canceled while the reply is sent", reply: reply, cancel: time.Millisecond, min: time.Millisecond, max: time.Millisecond},
	} {
		for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
			t.Run(test.name+"/"+network.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					h := new(Handler)
					if err := h.Init(&Config{Firewall: []*FirewallConfig{{Action: RuleAction_Block, Reply: test.reply}}}, nil); err != nil {
						t.Fatal(err)
					}
					ctx, cancel := context.WithCancel(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{
						Target: net.Destination{Network: network, Address: net.LocalHostIP, Port: 443},
					}}))
					defer cancel()
					reader := deafReader{closed: make(chan struct{})}
					defer close(reader.closed)
					var output bytes.Buffer
					start := time.Now()
					if test.cancel > 0 {
						time.AfterFunc(test.cancel, cancel)
					}
					if err := h.Process(ctx, &buf.Link{Reader: reader, Writer: &buf.BufferToBytesWriter{Writer: &output}}); err != nil {
						t.Fatal(err)
					}
					if held := time.Since(start); held < test.min || held > test.max {
						t.Errorf("the connection was held for %v, want %v to %v", held, test.min, test.max)
					}
					if want := test.reply.GetCustomResponseData(); !bytes.Equal(output.Bytes(), want) {
						t.Errorf("reply = %q, want %q", output.Bytes(), want)
					}
				})
			})
		}
	}
}

func TestFirewallReply(t *testing.T) {
	custom := bytes.Repeat([]byte("custom response"), buf.Size)
	for _, test := range []struct {
		name  string
		reply *Reply
		want  []byte
	}{
		{name: "default"},
		{name: "none", reply: &Reply{Type: "none"}},
		{name: "http", reply: &Reply{Type: "http"}},
		{name: "custom", reply: &Reply{Type: "custom", CustomResponseData: custom}, want: custom},
	} {
		t.Run(test.name, func(t *testing.T) {
			rule, err := buildRule(&FirewallConfig{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  test.reply,
			})
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			dest := net.TCPDestination(net.LocalHostIP, 80)
			if err := new(Handler).blackhole(context.Background(), buf.NewReader(bytes.NewReader(nil)), &buf.BufferToBytesWriter{Writer: &output}, rule, &dest); err != nil {
				t.Fatal(err)
			}
			if test.name == "http" {
				response, err := http.ReadResponse(bufio.NewReader(&output), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusForbidden {
					t.Fatalf("HTTP status = %d, want 403", response.StatusCode)
				}
			} else if !bytes.Equal(output.Bytes(), test.want) {
				t.Fatalf("reply has %d bytes, want %d", output.Len(), len(test.want))
			}
		})
	}
}

type rawMappedIPv6Addr [16]byte

func (a rawMappedIPv6Addr) IP() stdnet.IP           { return stdnet.IP(a[:]) }
func (rawMappedIPv6Addr) Domain() string            { panic("not a domain") }
func (rawMappedIPv6Addr) Family() net.AddressFamily { return net.AddressFamilyIPv6 }
func (a rawMappedIPv6Addr) String() string          { return "[" + a.IP().String() + "]" }
func (a rawMappedIPv6Addr) NetIPAddr() netip.Addr   { return netip.AddrFrom16([16]byte(a)) }

func TestDefaultBlockPrivateRuleBlocksIPv4MappedIPv6(t *testing.T) {
	mappedLoopback := rawMappedIPv6Addr{10: 0xff, 11: 0xff, 12: 127, 13: 0, 14: 0, 15: 1}
	mappedPublic := rawMappedIPv6Addr{10: 0xff, 11: 0xff, 12: 8, 13: 8, 14: 8, 15: 8}
	if !defaultBlockPrivateRule.Apply(net.Network_TCP, mappedLoopback, 443) {
		t.Fatal("defaultBlockPrivateRule failed to block ::ffff:127.0.0.1")
	}
	if defaultBlockPrivateRule.Apply(net.Network_TCP, mappedPublic, 443) {
		t.Fatal("defaultBlockPrivateRule unexpectedly blocked ::ffff:8.8.8.8")
	}
}
