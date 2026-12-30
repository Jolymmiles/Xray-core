package router

import (
	"testing"

	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// The process lookup gets the original target from either routing view the
// dispatcher passes: its own session context, or the fork's per-connection
// context, which the inbound workers use for TCP (docs/FORK.md). Upstream's
// 43b357a1 read it from the session context alone.
func TestProcessLookupSeesTheOriginalTargetOfEveryRoutingView(t *testing.T) {
	source := net.TCPDestination(net.ParseAddress("127.0.0.2"), 1234)
	original := net.TCPDestination(net.ParseAddress("127.0.0.3"), 443)
	rewritten := net.TCPDestination(net.ParseAddress("127.0.0.4"), 8443)
	inbound := session.Inbound{Source: source}
	outbound := session.Outbound{OriginalTarget: original, Target: rewritten}
	_, _, _, connectionView := session.ConnectionMetadataFromContext(
		session.ContextWithConnection(t.Context(), 0, inbound, outbound, session.Content{}))
	views := map[string]routing.Context{
		"connection": connectionView,
		"session":    &routing_session.Context{Inbound: &inbound, Outbound: &outbound},
	}
	for name, view := range views {
		for _, wrapped := range []routing.Context{view, &ResolvableContext{Context: view}, newScriptContext(view), newScriptContext(&ResolvableContext{Context: view})} {
			_, _, _, err := findProcess(wrapped, func(_, _ string, _ uint16, target string, port uint16) (int, string, string, error) {
				if target != "127.0.0.3" || port != 443 {
					t.Errorf("%s view (%T): the finder got %s:%d, want the original target 127.0.0.3:443", name, wrapped, target, port)
				}
				return 1, "", "", nil
			})
			if err != nil {
				t.Fatalf("%s view: %v", name, err)
			}
		}
	}
}

// The process rule asks the lookup for the original target on both routing
// views too: it calls the lookup itself, apart from the script's findProcess
// (docs/FORK.md).
func TestProcessRuleSeesTheOriginalTargetOfEveryRoutingView(t *testing.T) {
	source := net.TCPDestination(net.ParseAddress("127.0.0.2"), 1234)
	original := net.TCPDestination(net.ParseAddress("127.0.0.3"), 443)
	rewritten := net.TCPDestination(net.ParseAddress("127.0.0.4"), 8443)
	inbound := session.Inbound{Source: source}
	outbound := session.Outbound{OriginalTarget: original, Target: rewritten}
	_, _, _, connectionView := session.ConnectionMetadataFromContext(
		session.ContextWithConnection(t.Context(), 0, inbound, outbound, session.Content{}))
	views := map[string]routing.Context{
		"connection": connectionView,
		"session":    &routing_session.Context{Inbound: &inbound, Outbound: &outbound},
	}
	saved := processLookup
	defer func() { processLookup = saved }()
	for name, view := range views {
		var target string
		var port uint16
		processLookup = func(_, _ string, _ uint16, dstIP string, dstPort uint16) (int, string, string, error) {
			target, port = dstIP, dstPort
			return 1, "curl", "/usr/bin/curl", nil
		}
		if !NewProcessNameMatcher([]string{"curl"}).Apply(view) {
			t.Errorf("%s view: the process rule did not match its process", name)
		}
		if target != "127.0.0.3" || port != 443 {
			t.Errorf("%s view (%T): the rule asked for %s:%d, want the original target 127.0.0.3:443", name, view, target, port)
		}
	}
}
