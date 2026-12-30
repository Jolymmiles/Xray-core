package inbound

import (
	"context"
	stdnet "net"
	"testing"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type addressedConnection struct {
	inertConnection
	source, local *stdnet.TCPAddr
}

func (c addressedConnection) RemoteAddr() stdnet.Addr { return c.source }
func (c addressedConnection) LocalAddr() stdnet.Addr  { return c.local }

type keepingInbound struct{ kept []*session.Inbound }

func (*keepingInbound) Network() []net.Network { return []net.Network{net.Network_TCP} }

func (p *keepingInbound) Process(ctx context.Context, _ net.Network, _ stat.Connection, _ routing.Dispatcher) error {
	p.kept = append(p.kept, session.InboundFromContext(ctx))
	return nil
}

// What outlives a connection, such as a queued access log line, a dispatch
// under way or the context that a routing script kept, still has the
// addresses of that connection once later ones have come (docs/FORK.md).
func TestConnectionAddressesOutliveTheConnection(t *testing.T) {
	const connections = 32
	inbound := new(keepingInbound)
	worker := testWorker(net.Network_TCP, net.AnyIP, inbound, nil)
	for i := range byte(connections) {
		worker.handleConnection(t.Context(), &addressedConnection{
			source: &stdnet.TCPAddr{IP: stdnet.IP{192, 0, 2, i}, Port: 40000},
			local:  &stdnet.TCPAddr{IP: stdnet.IP{198, 51, 100, i}, Port: 443},
		})
	}
	if len(inbound.kept) != connections {
		t.Fatalf("%d connections were processed, want %d", len(inbound.kept), connections)
	}
	for i, kept := range inbound.kept {
		source, local := net.IP{192, 0, 2, byte(i)}, net.IP{198, 51, 100, byte(i)}
		if got := kept.Source.Address.IP(); !got.Equal(source) {
			t.Errorf("connection %d of %v has the source %v now", i, source, got)
		}
		if got := kept.Local.Address.IP(); !got.Equal(local) {
			t.Errorf("connection %d to %v has the local address %v now", i, local, got)
		}
	}
}
