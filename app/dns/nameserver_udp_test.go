package dns

import (
	"context"
	"testing"

	feature_dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type contentDispatcher struct {
	routing.Dispatcher
	content *session.Content
}

func (d *contentDispatcher) Dispatch(ctx context.Context, _ net.Destination) (*buf.Link, error) {
	d.content = session.ContentFromContext(ctx)
	return nil, errors.New("the link is not needed")
}

// The queries of all connections share a UDP link. It is routed and sniffed as
// one of its own, not as the connection whose query opened it (docs/FORK.md).
func TestUDPLinkDoesNotTakeTheContentOfItsFirstQuery(t *testing.T) {
	for _, skipResolve := range []bool{false, true} {
		dispatcher := new(contentDispatcher)
		server := NewClassicNameServer(net.UDPDestination(net.LocalHostIP, 53), dispatcher, true, false, 0, nil)
		content := &session.Content{
			Protocol:        "http1",
			Attributes:      map[string]string{"user-agent": "client"},
			SniffingRequest: session.SniffingRequest{Enabled: true},
			SkipDNSResolve:  skipResolve,
		}
		server.sendQuery(session.ContextWithContent(t.Context(), content), nil, "x.example.", feature_dns.IPOption{IPv4Enable: true})
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		got := dispatcher.content
		if got == nil {
			t.Fatal("the query opened no link")
		}
		if got == content || got.Protocol != "" || got.Attributes != nil || got.SniffingRequest.Enabled {
			t.Errorf("the link has the content %+v of the client", got)
		}
		// It keeps the lookup of a name server's own domain from asking for
		// itself.
		if got.SkipDNSResolve != skipResolve {
			t.Errorf("SkipDNSResolve = %t, want %t as the query", got.SkipDNSResolve, skipResolve)
		}
	}
}
