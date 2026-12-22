package router

import (
	"testing"

	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

// The fork routes a TCP connection from an inbound worker through its
// per-connection view, not upstream's routing/session.Context. The webhook
// event carries the inbound name, the user's level and the original and
// route targets on both views.
func TestWebhookEventCarriesSessionFieldsOnEveryRoutingView(t *testing.T) {
	source := net.TCPDestination(net.ParseAddress("127.0.0.2"), 1234)
	original := net.TCPDestination(net.ParseAddress("127.0.0.3"), 443)
	routed := net.TCPDestination(net.ParseAddress("127.0.0.4"), 8443)
	inbound := session.Inbound{
		Source: source,
		Name:   "in",
		User:   &protocol.MemoryUser{Email: "user@example", Level: 7},
	}
	outbound := session.Outbound{OriginalTarget: original, Target: original, RouteTarget: routed}
	_, _, _, connectionView := session.ConnectionMetadataFromContext(
		session.ContextWithConnection(t.Context(), 0, inbound, outbound, session.Content{}))
	for name, view := range map[string]routing.Context{
		"connection": connectionView,
		"session":    &routing_session.Context{Inbound: &inbound, Outbound: &outbound},
	} {
		ev := buildEvent(view, "out")
		if ev.InboundName == nil || *ev.InboundName != "in" {
			t.Errorf("%s view (%T): inboundName = %v, want in", name, view, ev.InboundName)
		}
		if ev.Level == nil || *ev.Level != 7 {
			t.Errorf("%s view (%T): level = %v, want 7", name, view, ev.Level)
		}
		if ev.OriginalTarget == nil || *ev.OriginalTarget != original.String() {
			t.Errorf("%s view (%T): originalTarget = %v, want %v", name, view, ev.OriginalTarget, original)
		}
		if ev.RouteTarget == nil || *ev.RouteTarget != routed.String() {
			t.Errorf("%s view (%T): routeTarget = %v, want %v", name, view, ev.RouteTarget, routed)
		}
	}
}
