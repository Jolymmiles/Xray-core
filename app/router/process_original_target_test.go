package router

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// The process lookup gets the original target from the session as the
// dispatcher may have it: apart in the context, or in the fork's
// per-connection context, which the inbound workers use for TCP
// (docs/FORK.md).
func TestProcessLookupSeesTheOriginalTargetOfEverySession(t *testing.T) {
	source := net.TCPDestination(net.ParseAddress("127.0.0.2"), 1234)
	original := net.TCPDestination(net.ParseAddress("127.0.0.3"), 443)
	rewritten := net.TCPDestination(net.ParseAddress("127.0.0.4"), 8443)
	inbound := session.Inbound{Source: source}
	outbound := session.Outbound{
		OriginalTarget: original, Target: rewritten,
		RouteTarget: net.TCPDestination(net.DomainAddress("example.com"), 443),
	}
	views := map[string]*Context{
		"connection": ContextFromSession(session.ContextWithConnection(t.Context(), 0, inbound, outbound, session.Content{})),
		"session":    ContextFromSession(sessionContext(&inbound, &outbound)),
	}
	for name, view := range views {
		for _, wrapped := range []*Context{view, contextWithDNSClient(t.Context(), view, &staticPerformanceDNS{})} {
			_, _, _, err := findProcess(wrapped, func(_, _ string, _ uint16, target string, port uint16) (int, string, string, error) {
				if target != "127.0.0.3" || port != 443 {
					t.Errorf("%s view: the finder got %s:%d, want the original target 127.0.0.3:443", name, target, port)
				}
				return 1, "", "", nil
			})
			if err != nil {
				t.Fatalf("%s view: %v", name, err)
			}
		}
	}
}

// The process rule asks the lookup for the original target of both too: it
// calls the lookup itself, apart from the script's findProcess
// (docs/FORK.md).
func TestProcessRuleSeesTheOriginalTargetOfEverySession(t *testing.T) {
	source := net.TCPDestination(net.ParseAddress("127.0.0.2"), 1234)
	original := net.TCPDestination(net.ParseAddress("127.0.0.3"), 443)
	rewritten := net.TCPDestination(net.ParseAddress("127.0.0.4"), 8443)
	inbound := session.Inbound{Source: source}
	outbound := session.Outbound{OriginalTarget: original, Target: rewritten}
	views := map[string]*Context{
		"connection": ContextFromSession(session.ContextWithConnection(t.Context(), 0, inbound, outbound, session.Content{})),
		"session":    ContextFromSession(sessionContext(&inbound, &outbound)),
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
			t.Errorf("%s view: the rule asked for %s:%d, want the original target 127.0.0.3:443", name, target, port)
		}
	}
}
