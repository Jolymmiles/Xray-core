package dispatcher

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type taggedOutboundManager struct {
	outbound.Manager
	tags []string
}

func (m *taggedOutboundManager) GetHandler(tag string) outbound.Handler {
	m.tags = append(m.tags, tag)
	return new(captureOutbound)
}

// callbackReader calls read before it returns its payload.
type callbackReader struct {
	payload []byte
	read    func()
}

func (r *callbackReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.read()
	return buf.MultiBuffer{buf.FromBytes(r.payload)}, nil
}

// Rules can change while a connection is sniffed. The new ones see its HTTP
// attributes also when those before had no use for them (docs/FORK.md).
func TestRuleAddedWhileSniffingSeesTheAttributes(t *testing.T) {
	static := func(tag string) *router.RoutingRule {
		return &router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: tag}, Networks: []net.Network{net.Network_TCP}}
	}
	byAgent := static("agent")
	byAgent.Attributes = map[string]string{"user-agent": "benchmark"}

	source := new(router.Router)
	common.Must(source.Init(t.Context(), &router.Config{Rule: []*router.RoutingRule{static("other")}}, nil, nil, nil))
	outbounds := new(taggedOutboundManager)
	dispatcher := new(DefaultDispatcher)
	dispatcher.init(outbounds, source, &policy.Instance{}, nil, nil)

	destination := net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 80)
	ctx := session.ContextWithConnection(context.Background(), 1, session.Inbound{}, session.Outbound{}, session.Content{
		SniffingRequest: session.SniffingRequest{Enabled: true},
	})
	reader := &callbackReader{
		payload: []byte("GET / HTTP/1.1\r\nHost: x.example\r\nUser-Agent: benchmark\r\n\r\n"),
		read: func() {
			common.Must(source.ReloadRules(&router.Config{Rule: []*router.RoutingRule{byAgent, static("other")}}, false))
		},
	}
	common.Must(dispatcher.DispatchLink(ctx, destination, &buf.Link{Reader: reader, Writer: buf.Discard}))
	if len(outbounds.tags) != 1 || outbounds.tags[0] != "agent" {
		t.Errorf("the connection was routed to %v, want agent by its User-Agent", outbounds.tags)
	}
}
