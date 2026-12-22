package inbound

import (
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/filter"
)

func TestPassthroughFilterPreservesHubPacketMetadata(t *testing.T) {
	settings := &internet.SocketConfig{ReceiveOriginalDestAddress: true}
	stack := internet.NewFinalMask(nil, []internet.UDPMask{&filter.Config{}}, settings)
	hub := startUDPReads(t, &internet.MemoryStreamConfig{FinalMask: stack})
	client, err := net.DialUDP("udp4", nil, hub.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-hub.cache:
		if p == nil {
			t.Fatal("hub closed")
		}
		defer p.Payload.Release()
		want := xnet.DestinationFromAddr(hub.Addr())
		if p.PhysicalPeer != p.Source || p.Target != want {
			t.Fatalf("peer %v, want %v; target %v, want %v", p.PhysicalPeer, p.Source, p.Target, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no datagram delivered")
	}
}
