package router

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

// The inbound workers keep the session of a TCP connection in the fork's
// per-connection context. The webhook event carries the inbound name, the
// user's level and the original and route targets from there as from a session
// apart in the context.
func TestWebhookEventCarriesSessionFieldsOnEverySession(t *testing.T) {
	source := net.TCPDestination(net.ParseAddress("127.0.0.2"), 1234)
	original := net.TCPDestination(net.ParseAddress("127.0.0.3"), 443)
	routed := net.TCPDestination(net.ParseAddress("127.0.0.4"), 8443)
	inbound := session.Inbound{
		Source: source,
		Name:   "in",
		User:   &protocol.MemoryUser{Email: "user@example", Level: 7},
	}
	outbound := session.Outbound{OriginalTarget: original, Target: original, RouteTarget: routed}
	for name, view := range map[string]*Context{
		"connection": ContextFromSession(session.ContextWithConnection(t.Context(), 0, inbound, outbound, session.Content{})),
		"session":    ContextFromSession(sessionContext(&inbound, &outbound)),
	} {
		ev := buildEvent(view, "out")
		if ev.InboundName == nil || *ev.InboundName != "in" {
			t.Errorf("%s view: inboundName = %v, want in", name, ev.InboundName)
		}
		if ev.Level == nil || *ev.Level != 7 {
			t.Errorf("%s view: level = %v, want 7", name, ev.Level)
		}
		if ev.OriginalTarget == nil || *ev.OriginalTarget != original.String() {
			t.Errorf("%s view: originalTarget = %v, want %v", name, ev.OriginalTarget, original)
		}
		if ev.RouteTarget == nil || *ev.RouteTarget != routed.String() {
			t.Errorf("%s view: routeTarget = %v, want %v", name, ev.RouteTarget, routed)
		}
	}
}
